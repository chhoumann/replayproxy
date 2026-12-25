use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use hyper::{
    Method, Uri,
    header::{HeaderName, HeaderValue},
};
use mlua::{Function, Lua, LuaString, Table, Value, VmState};

pub const TRANSFORM_FUNCTION_NAME: &str = "transform";

#[derive(Clone, Copy, Default)]
pub(crate) struct Script<'a> {
    pub label: &'a str,
    pub source: &'a str,
    pub timeout_ms: u64,
    pub memory_limit_bytes: usize,
}

const DISABLED_SCRIPT_GLOBALS: &[&str] = &["require", "os", "dofile", "loadfile"];

#[derive(Clone, Copy)]
struct ScriptHook {
    hook_name: &'static str,
    global_name: &'static str,
}

const ON_REQUEST_HOOK: ScriptHook = ScriptHook {
    hook_name: "on_request",
    global_name: "request",
};
const ON_RESPONSE_HOOK: ScriptHook = ScriptHook {
    hook_name: "on_response",
    global_name: "response",
};
const ON_RECORD_HOOK: ScriptHook = ScriptHook {
    hook_name: "on_record",
    global_name: "recording",
};
const ON_REPLAY_HOOK: ScriptHook = ScriptHook {
    hook_name: "on_replay",
    global_name: "response",
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl ScriptRequest {
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers,
            body,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl ScriptResponse {
    pub fn new(status: u16, headers: BTreeMap<String, String>, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRecording {
    pub request: ScriptRequest,
    pub response: ScriptResponse,
}

impl ScriptRecording {
    pub fn new(request: ScriptRequest, response: ScriptResponse) -> Self {
        Self { request, response }
    }
}

pub fn run_on_request_script(
    route_ref: &str,
    script_label: &str,
    script_source: &str,
    request: &mut ScriptRequest,
) -> anyhow::Result<()> {
    run_on_request_with_options(
        route_ref,
        Script {
            label: script_label,
            source: script_source,
            ..Script::default()
        },
        request,
    )
}

pub(crate) fn run_on_request_with_options(
    route_ref: &str,
    script: Script<'_>,
    request: &mut ScriptRequest,
) -> anyhow::Result<()> {
    let transformed = run_message_script(
        route_ref,
        ON_REQUEST_HOOK,
        script,
        request,
        request_to_lua_table,
        request_from_lua_table,
    )?;
    *request = transformed;
    Ok(())
}

pub fn run_on_response_script(
    route_ref: &str,
    script_label: &str,
    script_source: &str,
    response: &mut ScriptResponse,
) -> anyhow::Result<()> {
    run_on_response_with_options(
        route_ref,
        Script {
            label: script_label,
            source: script_source,
            ..Script::default()
        },
        response,
    )
}

pub(crate) fn run_on_response_with_options(
    route_ref: &str,
    script: Script<'_>,
    response: &mut ScriptResponse,
) -> anyhow::Result<()> {
    let transformed = run_message_script(
        route_ref,
        ON_RESPONSE_HOOK,
        script,
        response,
        response_to_lua_table,
        response_from_lua_table,
    )?;
    *response = transformed;
    Ok(())
}

pub fn run_on_record_script(
    route_ref: &str,
    script_label: &str,
    script_source: &str,
    recording: &mut ScriptRecording,
) -> anyhow::Result<()> {
    run_on_record_with_options(
        route_ref,
        Script {
            label: script_label,
            source: script_source,
            ..Script::default()
        },
        recording,
    )
}

pub(crate) fn run_on_record_with_options(
    route_ref: &str,
    script: Script<'_>,
    recording: &mut ScriptRecording,
) -> anyhow::Result<()> {
    let transformed = run_message_script(
        route_ref,
        ON_RECORD_HOOK,
        script,
        recording,
        recording_to_lua_table,
        recording_from_lua_table,
    )?;
    *recording = transformed;
    Ok(())
}

pub fn run_on_replay_script(
    route_ref: &str,
    script_label: &str,
    script_source: &str,
    response: &mut ScriptResponse,
) -> anyhow::Result<()> {
    run_on_replay_with_options(
        route_ref,
        Script {
            label: script_label,
            source: script_source,
            ..Script::default()
        },
        response,
    )
}

pub(crate) fn run_on_replay_with_options(
    route_ref: &str,
    script: Script<'_>,
    response: &mut ScriptResponse,
) -> anyhow::Result<()> {
    let transformed = run_message_script(
        route_ref,
        ON_REPLAY_HOOK,
        script,
        response,
        response_to_lua_table,
        response_from_lua_table,
    )?;
    *response = transformed;
    Ok(())
}

fn run_message_script<T>(
    route_ref: &str,
    hook: ScriptHook,
    script: Script<'_>,
    message: &T,
    to_lua_table: fn(&Lua, &T) -> mlua::Result<Table>,
    from_lua_table: fn(Table) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let script_label = script.label;
    let lua = prepare_script_runtime(
        route_ref,
        hook.hook_name,
        script_label,
        script.memory_limit_bytes,
    )?;
    let globals = lua.globals();
    let message_table = to_lua_table(&lua, message).map_err(|err| {
        script_context_error(
            route_ref,
            hook.hook_name,
            script_label,
            "prepare script input",
            err,
        )
    })?;
    globals
        .set(hook.global_name, message_table.clone())
        .map_err(|err| {
            script_context_error(route_ref, hook.hook_name, script_label, "set globals", err)
        })?;

    let chunk = lua
        .load(script.source)
        .set_name(script_label)
        .into_function()
        .map_err(|err| {
            script_context_error(route_ref, hook.hook_name, script_label, "compile", err)
        })?;
    // The limit covers only the script's own execution, not VM setup and compilation.
    if script.timeout_ms > 0 {
        arm_execution_limit(&lua, Duration::from_millis(script.timeout_ms));
    }
    chunk.call::<()>(()).map_err(|err| {
        script_context_error(route_ref, hook.hook_name, script_label, "execute", err)
    })?;

    let transform_fn: Option<Function> = globals.get(TRANSFORM_FUNCTION_NAME).map_err(|err| {
        script_context_error(
            route_ref,
            hook.hook_name,
            script_label,
            "load transform()",
            err,
        )
    })?;
    if let Some(transform_fn) = transform_fn {
        let result: Value = transform_fn.call(message_table).map_err(|err| {
            script_context_error(
                route_ref,
                hook.hook_name,
                script_label,
                "call transform()",
                err,
            )
        })?;
        match result {
            Value::Nil => {}
            Value::Table(table) => {
                globals.set(hook.global_name, table).map_err(|err| {
                    script_context_error(
                        route_ref,
                        hook.hook_name,
                        script_label,
                        "apply transform() result",
                        err,
                    )
                })?;
            }
            _ => {
                bail!(
                    "lua `{}` script failed for route `{route_ref}` in `{script_label}`: `{TRANSFORM_FUNCTION_NAME}` must return a table or nil",
                    hook.hook_name
                );
            }
        }
    }

    let transformed_table: Table = globals.get(hook.global_name).map_err(|err| {
        script_context_error(
            route_ref,
            hook.hook_name,
            script_label,
            "read transformed value",
            err,
        )
    })?;
    from_lua_table(transformed_table).map_err(|err| {
        script_context_error(
            route_ref,
            hook.hook_name,
            script_label,
            "decode transformed value",
            err,
        )
    })
}

fn prepare_script_runtime(
    route_ref: &str,
    hook_name: &str,
    script_label: &str,
    memory_limit_bytes: usize,
) -> anyhow::Result<Lua> {
    let lua = Lua::new();
    let globals = lua.globals();
    for global_name in DISABLED_SCRIPT_GLOBALS {
        globals.raw_set(*global_name, Value::Nil).map_err(|err| {
            script_context_error(route_ref, hook_name, script_label, "restrict globals", err)
        })?;
    }

    lua.sandbox(true).map_err(|err| {
        script_context_error(route_ref, hook_name, script_label, "enable sandbox", err)
    })?;
    if memory_limit_bytes > 0 {
        lua.set_memory_limit(memory_limit_bytes).map_err(|err| {
            script_context_error(
                route_ref,
                hook_name,
                script_label,
                "apply memory limit",
                err,
            )
        })?;
    }
    Ok(lua)
}

fn arm_execution_limit(lua: &Lua, timeout: Duration) {
    let start = Instant::now();
    lua.set_interrupt(move |_| {
        if start.elapsed() >= timeout {
            return Err(mlua::Error::runtime(format!(
                "script exceeded {}ms execution limit",
                timeout.as_millis()
            )));
        }
        Ok(VmState::Continue)
    });
}

fn request_to_lua_table(lua: &Lua, request: &ScriptRequest) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    table.set("method", request.method.as_str())?;
    table.set("url", request.url.as_str())?;
    table.set("headers", headers_to_lua_table(lua, &request.headers)?)?;
    table.set("body", lua.create_string(&request.body)?)?;
    Ok(table)
}

fn response_to_lua_table(lua: &Lua, response: &ScriptResponse) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    table.set("status", response.status)?;
    table.set("headers", headers_to_lua_table(lua, &response.headers)?)?;
    table.set("body", lua.create_string(&response.body)?)?;
    Ok(table)
}

fn recording_to_lua_table(lua: &Lua, recording: &ScriptRecording) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    table.set("request", request_to_lua_table(lua, &recording.request)?)?;
    table.set("response", response_to_lua_table(lua, &recording.response)?)?;
    Ok(table)
}

fn request_from_lua_table(table: Table) -> anyhow::Result<ScriptRequest> {
    let method: String = table
        .get("method")
        .map_err(|err| anyhow::anyhow!("`request.method` must be present and a string: {err}"))?;
    if method.trim().is_empty() {
        bail!("`request.method` must not be empty");
    }
    Method::from_bytes(method.as_bytes())
        .with_context(|| format!("`request.method` is not a valid HTTP method: `{method}`"))?;

    let url: String = table
        .get("url")
        .map_err(|err| anyhow::anyhow!("`request.url` must be present and a string: {err}"))?;
    if url.trim().is_empty() {
        bail!("`request.url` must not be empty");
    }
    let _: Uri = url
        .parse()
        .with_context(|| format!("`request.url` is not a valid URI: `{url}`"))?;

    let headers = headers_from_lua_table(
        table
            .get("headers")
            .map_err(|err| anyhow::anyhow!("load `request.headers`: {err}"))?,
    )?;
    let body = body_from_lua_table(&table, "body")?;

    Ok(ScriptRequest {
        method,
        url,
        headers,
        body,
    })
}

fn response_from_lua_table(table: Table) -> anyhow::Result<ScriptResponse> {
    let status: u16 = table.get("status").map_err(|err| {
        anyhow::anyhow!("`response.status` must be present and an integer: {err}")
    })?;
    hyper::StatusCode::from_u16(status)
        .with_context(|| format!("`response.status` must be a valid HTTP status code: {status}"))?;

    let headers = headers_from_lua_table(
        table
            .get("headers")
            .map_err(|err| anyhow::anyhow!("load `response.headers`: {err}"))?,
    )?;
    let body = body_from_lua_table(&table, "body")?;

    Ok(ScriptResponse {
        status,
        headers,
        body,
    })
}

fn recording_from_lua_table(table: Table) -> anyhow::Result<ScriptRecording> {
    let request_table: Table = table
        .get("request")
        .map_err(|err| anyhow::anyhow!("`recording.request` must be present and a table: {err}"))?;
    let response_table: Table = table.get("response").map_err(|err| {
        anyhow::anyhow!("`recording.response` must be present and a table: {err}")
    })?;
    Ok(ScriptRecording {
        request: request_from_lua_table(request_table)?,
        response: response_from_lua_table(response_table)?,
    })
}

fn headers_to_lua_table(lua: &Lua, headers: &BTreeMap<String, String>) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    for (name, value) in headers {
        table.set(name.as_str(), value.as_str())?;
    }
    Ok(table)
}

fn headers_from_lua_table(
    headers_table: Option<Table>,
) -> anyhow::Result<BTreeMap<String, String>> {
    let Some(headers_table) = headers_table else {
        return Ok(BTreeMap::new());
    };
    let mut headers = BTreeMap::new();
    for pair in headers_table.pairs::<String, Value>() {
        let (name, value) = pair.map_err(|err| anyhow::anyhow!("iterate headers table: {err}"))?;
        if name.trim().is_empty() {
            bail!("header names in script output must not be empty");
        }
        HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("header name `{name}` is invalid"))?;

        let value = match value {
            Value::String(value) => lua_string_to_utf8(&value)
                .with_context(|| format!("header `{name}` must contain valid UTF-8 text"))?,
            _ => bail!("header `{name}` must be a string"),
        };
        HeaderValue::from_str(&value)
            .with_context(|| format!("header `{name}` has an invalid value"))?;
        headers.insert(name, value);
    }
    Ok(headers)
}

fn body_from_lua_table(table: &Table, field_name: &str) -> anyhow::Result<Vec<u8>> {
    let body: Option<LuaString> = table
        .get(field_name)
        .map_err(|err| anyhow::anyhow!("`{field_name}` must be a string when present: {err}"))?;
    let Some(body) = body else {
        return Ok(Vec::new());
    };
    Ok(body.as_bytes().as_ref().to_vec())
}

fn lua_string_to_utf8(value: &LuaString) -> anyhow::Result<String> {
    let bytes = value.as_bytes();
    let utf8 = std::str::from_utf8(bytes.as_ref()).context("string is not valid UTF-8")?;
    Ok(utf8.to_owned())
}

fn script_context_error(
    route_ref: &str,
    hook_name: &str,
    script_label: &str,
    stage: &str,
    source: impl std::fmt::Display,
) -> anyhow::Error {
    anyhow::anyhow!(
        "lua `{hook_name}` script failed for route `{route_ref}` in `{script_label}` while {stage}: {source}"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        Script, ScriptRecording, ScriptRequest, ScriptResponse, run_on_record_script,
        run_on_replay_script, run_on_request_script, run_on_response_script,
    };
    use std::collections::BTreeMap;

    fn headers(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn request_script_can_mutate_method_url_headers_and_body() {
        let mut request = ScriptRequest::new(
            "GET",
            "/v1/messages",
            headers(&[("x-initial", "one")]),
            b"body".to_vec(),
        );
        let script = r#"
request.method = "POST"
request.url = request.url .. "?stream=true"
request.headers["authorization"] = "Bearer token"
request.body = request.body .. "::rewritten"
"#;

        run_on_request_script(
            "routes[0] (anthropic)",
            "scripts/auth.lua",
            script,
            &mut request,
        )
        .unwrap();

        assert_eq!(request.method, "POST");
        assert_eq!(request.url, "/v1/messages?stream=true");
        assert_eq!(
            request.headers.get("authorization"),
            Some(&"Bearer token".to_string())
        );
        assert_eq!(request.body, b"body::rewritten");
    }

    #[test]
    fn response_script_can_mutate_status_headers_and_body() {
        let mut response = ScriptResponse::new(
            200,
            headers(&[("content-type", "text/plain")]),
            b"ok".to_vec(),
        );
        let script = r#"
function transform(response)
  response.status = 202
  response.headers["x-cache"] = "hit"
  response.body = response.body .. "::patched"
  return response
end
"#;

        run_on_response_script(
            "routes[1] (chat)",
            "scripts/response.lua",
            script,
            &mut response,
        )
        .unwrap();

        assert_eq!(response.status, 202);
        assert_eq!(response.headers.get("x-cache"), Some(&"hit".to_string()));
        assert_eq!(response.body, b"ok::patched");
    }

    #[test]
    fn script_errors_include_route_and_hook_context() {
        let mut request = ScriptRequest::new("GET", "/v1", BTreeMap::new(), Vec::new());
        let err = run_on_request_script(
            "routes[2] (openai)",
            "scripts/request.lua",
            "error('boom')",
            &mut request,
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("on_request"), "err: {message}");
        assert!(message.contains("routes[2] (openai)"), "err: {message}");
        assert!(message.contains("scripts/request.lua"), "err: {message}");
        assert!(message.contains("boom"), "err: {message}");
    }

    #[test]
    fn record_script_can_mutate_nested_request_and_response_values() {
        let mut recording = ScriptRecording::new(
            ScriptRequest::new(
                "POST",
                "/v1/chat",
                headers(&[("authorization", "Bearer live")]),
                br#"{"secret":"token"}"#.to_vec(),
            ),
            ScriptResponse::new(200, headers(&[("x-cache", "miss")]), b"upstream".to_vec()),
        );
        let script = r#"
function transform(recording)
  recording.request.headers["authorization"] = "[REDACTED]"
  recording.request.body = "{\"secret\":\"[REDACTED]\"}"
  recording.response.status = 203
  recording.response.headers["x-cache"] = "recorded"
  recording.response.body = "stored-response"
  return recording
end
"#;

        run_on_record_script(
            "routes[3] (record)",
            "scripts/on_record.lua",
            script,
            &mut recording,
        )
        .unwrap();

        assert_eq!(
            recording.request.headers.get("authorization"),
            Some(&"[REDACTED]".to_string())
        );
        assert_eq!(recording.request.body, br#"{"secret":"[REDACTED]"}"#);
        assert_eq!(recording.response.status, 203);
        assert_eq!(
            recording.response.headers.get("x-cache"),
            Some(&"recorded".to_string())
        );
        assert_eq!(recording.response.body, b"stored-response");
    }

    #[test]
    fn replay_script_can_mutate_cached_response() {
        let mut response = ScriptResponse::new(
            201,
            headers(&[("content-type", "text/plain")]),
            b"cached".to_vec(),
        );
        let script = r#"
response.status = 202
response.headers["x-replayed"] = "1"
response.body = "transformed-cache"
"#;

        run_on_replay_script(
            "routes[4] (replay)",
            "scripts/on_replay.lua",
            script,
            &mut response,
        )
        .unwrap();

        assert_eq!(response.status, 202);
        assert_eq!(response.headers.get("x-replayed"), Some(&"1".to_string()));
        assert_eq!(response.body, b"transformed-cache");
    }

    #[test]
    fn scripts_run_with_require_and_os_disabled() {
        let mut request = ScriptRequest::new("GET", "/v1", BTreeMap::new(), Vec::new());
        let script = r#"
if require ~= nil then
  error("require should be disabled")
end
if os ~= nil then
  error("os should be disabled")
end
request.headers["x-sandbox"] = "1"
"#;

        run_on_request_script(
            "routes[5] (sandbox)",
            "scripts/sandbox.lua",
            script,
            &mut request,
        )
        .unwrap();

        assert_eq!(request.headers.get("x-sandbox"), Some(&"1".to_string()));
    }

    #[test]
    fn sweep_default_script_memory() {
        let mut request = ScriptRequest::new("GET", "/", BTreeMap::new(), Vec::new());
        run_on_request_script(
            "route",
            "test.lua",
            r#"request.body = string.rep("x", 17 * 1024 * 1024)"#,
            &mut request,
        )
        .unwrap();
        assert_eq!(request.body.len(), 17 * 1024 * 1024);
    }

    #[test]
    fn sweep_default_script_duration() {
        let mut request = ScriptRequest::new("GET", "/", BTreeMap::new(), Vec::new());
        run_on_request_script(
            "route",
            "test.lua",
            "local n = 0 for i = 1, 20000000 do n += i end request.body = tostring(n)",
            &mut request,
        )
        .unwrap();
        assert_eq!(request.body, b"200000010000000");
    }

    #[test]
    fn script_execution_timeout_is_enforced() {
        let mut request = ScriptRequest::new("GET", "/v1", BTreeMap::new(), Vec::new());
        let err = super::run_on_request_with_options(
            "routes[6] (timeout)",
            Script {
                label: "scripts/timeout.lua",
                source: "while true do end",
                timeout_ms: 10,
                ..Script::default()
            },
            &mut request,
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("execution limit"), "err: {message}");
    }

    #[test]
    fn script_memory_limit_is_enforced() {
        let mut request = ScriptRequest::new("GET", "/v1", BTreeMap::new(), Vec::new());
        let err = super::run_on_request_with_options(
            "routes[7] (memory)",
            Script {
                label: "scripts/memory.lua",
                source: r#"request.body = string.rep("x", 2097152)"#,
                memory_limit_bytes: 1024 * 1024,
                ..Script::default()
            },
            &mut request,
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(
            message.to_ascii_lowercase().contains("memory"),
            "err: {message}"
        );
    }
}
