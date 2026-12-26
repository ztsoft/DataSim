//! 报文生成器：Syslog 与 Kafka 共用的模板渲染 + 数据源（内置语料 / 日志文件）。

use anyhow::{bail, Context, Result};
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::core::logbus::{log_err, log_warn};
use crate::core::template::{RenderCtx, Template};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodySource {
    Builtin,
    File,
}

pub struct GenParams<'a> {
    pub template: &'a str,
    pub hostname: &'a str,
    pub app: &'a str,
    pub proc_id: &'a str,
    pub msgid: &'a str,
    /// 0-7；255 表示每条随机
    pub severity: u8,
    pub facility: u8,
    pub src_ip: &'a str,
    pub body_source: BodySource,
    pub log_file: Option<&'a str>,
    pub file_loop: bool,
    pub file_shuffle: bool,
    /// 报文输出编码
    pub encoding: crate::core::encoding::TextEncoding,
    /// 导入文件时强制使用的源编码；None 表示自动探测
    pub file_encoding: Option<crate::core::encoding::TextEncoding>,
    /// 自定义字段（模板 `{{f:名称}}` 与日志行改写）
    pub fields: &'a [crate::core::fields::FieldSpec],
    /// Avro 编码器；None 表示模板渲染结果按 [`Self::encoding`] 直接转字节
    pub avro: Option<&'a crate::core::avro::Codec>,
    /// 开始发送前已重新读好的文件行（文件模式）；None 表示由 Generator 自己按 `log_file` 读取
    pub preloaded_lines: Option<&'a [String]>,
}

/// 读取「导入文件」数据源的全部非空行（按指定编码或自动探测）。
/// 每次点击「开始发送 / 开始生产」前都会调用，确保使用的是文件当前最新内容。
pub fn read_source_lines(
    path: &str,
    file_encoding: Option<crate::core::encoding::TextEncoding>,
) -> Result<(Vec<String>, crate::core::encoding::TextEncoding)> {
    // Windows 下的日志文件常为 GBK，直接 read_to_string 会整体失败，
    // 因此统一走编码探测/指定编码解码
    let (text, used, lossy) =
        crate::core::encoding::read_text_file(std::path::Path::new(path), file_encoding)
            .with_context(|| format!("读取日志文件失败: {path}"))?;
    if lossy {
        log_warn!(
            "生成器",
            "日志文件 {} 按 {} 解码时存在非法字节，已替换为占位符",
            path,
            used.label()
        );
    }
    let lines: Vec<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.to_string())
        .collect();
    if lines.is_empty() {
        bail!("日志文件内容为空: {path}");
    }
    Ok((lines, used))
}

/// 点击开始发送前预读数据源：文件模式读取当前文件内容并返回行列表；内置语料返回 None。
pub fn preload_body_lines(
    source: BodySource,
    log_file: Option<&str>,
    file_encoding: Option<crate::core::encoding::TextEncoding>,
) -> Result<Option<Vec<String>>> {
    match source {
        BodySource::Builtin => Ok(None),
        BodySource::File => {
            let path = log_file
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow::anyhow!("已选择文件模式，但未指定日志文件"))?;
            let (lines, _used) = read_source_lines(path, file_encoding)?;
            Ok(Some(lines))
        }
    }
}

pub struct Generator {
    /// 报文输出编码（运行时可变，故所有编码表都会保留）
    encoding: crate::core::encoding::TextEncoding,
    /// 自定义字段配置
    fields: Vec<crate::core::fields::FieldSpec>,
    /// Avro 编码器（Some 时模板输出按 schema 编码）
    avro: Option<crate::core::avro::Codec>,
    /// 累计编码失败条数。调用方据此区分「数据源耗尽」与「本条编码失败」
    pub encode_errors: u64,
    /// 最近一次编码失败的原因（供启动预检给出可读提示）
    pub last_encode_error: Option<String>,
    tpl: Template,
    host_tpl: Template,
    proc_tpl: Template,
    app_tpl: Template,
    msgid_tpl: Template,
    lines: Vec<String>,
    body_source: BodySource,
    file_loop: bool,
    file_shuffle: bool,
    file_idx: usize,
    shuffle_order: Vec<usize>,
    seq: u64,
    severity: u8,
    facility: u8,
    src_ip: String,
}

impl Generator {
    pub fn new(p: &GenParams<'_>) -> Result<Self> {
        let (lines, body_source) = match p.body_source {
            BodySource::File => {
                let lines: Vec<String> = match p.preloaded_lines {
                    Some(pre) => pre.to_vec(),
                    None => {
                        let path = p.log_file.ok_or_else(|| {
                            anyhow::anyhow!("已选择文件模式，但未指定日志文件")
                        })?;
                        read_source_lines(path, p.file_encoding)?.0
                    }
                };
                if lines.is_empty() {
                    bail!(
                        "日志文件内容为空: {}",
                        p.log_file.unwrap_or("（未指定文件）")
                    );
                }
                (lines, BodySource::File)
            }
            BodySource::Builtin => (
                crate::syslog::BUILTIN_LINES
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                BodySource::Builtin,
            ),
        };

        let mut shuffle_order: Vec<usize> = (0..lines.len()).collect();
        if p.file_shuffle {
            shuffle_order.shuffle(&mut rand::thread_rng());
        }

        let src_ip = if p.src_ip == "0.0.0.0" || p.src_ip.trim().is_empty() {
            crate::core::util::primary_local_ip()
                .map(|i| i.to_string())
                .unwrap_or_else(|| "127.0.0.1".into())
        } else {
            p.src_ip.to_string()
        };

        Ok(Self {
            tpl: Template::new(p.template),
            host_tpl: Template::new(p.hostname),
            proc_tpl: Template::new(p.proc_id),
            app_tpl: Template::new(p.app),
            msgid_tpl: Template::new(p.msgid),
            lines,
            body_source,
            file_loop: p.file_loop,
            file_shuffle: p.file_shuffle,
            file_idx: 0,
            shuffle_order,
            seq: 0,
            severity: p.severity,
            facility: p.facility,
            src_ip,
            encoding: p.encoding,
            fields: p.fields.to_vec(),
            avro: p.avro.cloned(),
            encode_errors: 0,
            last_encode_error: None,
        })
    }

    #[allow(dead_code)]
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    #[allow(dead_code)]
    pub fn src_ip(&self) -> &str {
        &self.src_ip
    }

    fn next_body(&mut self, rng: &mut impl Rng) -> Option<String> {
        if self.body_source == BodySource::File {
            if self.file_idx >= self.lines.len() {
                if !self.file_loop {
                    return None;
                }
                self.file_idx = 0;
                if self.file_shuffle {
                    self.shuffle_order.shuffle(rng);
                }
            }
            let idx = if self.file_shuffle {
                self.shuffle_order[self.file_idx]
            } else {
                self.file_idx
            };
            self.file_idx += 1;
            Some(self.lines[idx].clone())
        } else {
            let i = rng.gen_range(0..self.lines.len());
            Some(self.lines[i].clone())
        }
    }

    /// 生成下一条报文；返回 None 表示数据源已耗尽。
    pub fn next_msg(&mut self, rng: &mut impl Rng) -> Option<Vec<u8>> {
        let raw_body = self.next_body(rng)?;
        self.seq += 1;
        let severity = if self.severity == u8::MAX {
            rng.gen_range(0u8..8)
        } else {
            self.severity.min(7)
        };

        // 先按配置生成自定义字段的当次取值
        let values = crate::core::fields::sample_all(&self.fields, rng);
        let field_refs: Vec<(&str, &str)> = values
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // 文件模式下，把日志行里同名字段的值就地替换（改字段而不改整行）
        let rewritten: Option<String> = if self.body_source == BodySource::File && !values.is_empty()
        {
            let mut line = raw_body.clone();
            for (k, v) in &values {
                line = crate::core::fields::rewrite_line(&line, k, v);
            }
            Some(line)
        } else {
            None
        };
        let body_view: Option<&str> = rewritten.as_deref().or(Some(raw_body.as_str()));

        let base = RenderCtx {
            hostname: "",
            ip: &self.src_ip,
            app: "",
            proc_id: "",
            msgid: "",
            seq: self.seq,
            severity,
            facility: self.facility,
            body: body_view,
            fields: &field_refs,
        };
        let host = self.host_tpl.render(&base, rng);
        let base_host = RenderCtx { hostname: &host, ..base };
        let proc = self.proc_tpl.render(&base_host, rng);
        let base_proc = RenderCtx {
            proc_id: &proc,
            ..base_host
        };
        let app = self.app_tpl.render(&base_proc, rng);
        let base_app = RenderCtx { app: &app, ..base_proc };
        let msgid = self.msgid_tpl.render(&base_app, rng);

        let ctx = RenderCtx {
            hostname: &host,
            ip: &self.src_ip,
            app: &app,
            proc_id: &proc,
            msgid: &msgid,
            seq: self.seq,
            severity,
            facility: self.facility,
            body: body_view,
            fields: &field_refs,
        };
        let text = self.tpl.render(&ctx, rng);

        match &self.avro {
            // 纯文本：按配置的字符编码转字节
            None => {
                let (bytes, _lossy) = self.encoding.encode(&text);
                Some(bytes)
            }
            // Avro：模板要渲染出 JSON 记录，再按 schema 编码
            Some(codec) => match codec.encode_json(&text) {
                Ok(bytes) => Some(bytes),
                Err(e) => {
                    self.encode_errors += 1;
                    self.last_encode_error = Some(e.to_string());
                    // 只详报前 3 次，避免每秒上万条时刷爆日志
                    if self.encode_errors <= 3 {
                        log_err!("AVRO", "第 {} 条编码失败：{e}", self.encode_errors);
                        if self.encode_errors == 3 {
                            log_warn!("AVRO", "后续同类错误不再逐条输出，请检查 schema 与记录模板");
                        }
                    }
                    None
                }
            },
        }
    }
}
