//! OTLP/HTTP JSON (`ExportTraceServiceRequest`) without an
//! OpenTelemetry crate. Times are decimal strings so a uint64 does
//! not lose precision in JSON.

use serde_json::{json, Value};

use super::trace::hex_encode;

/// Span outcome. Codes match the OTLP status enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanStatus {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

/// One span ready to export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanRecord {
    pub name: String,
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub start_unix_nano: u64,
    pub end_unix_nano: u64,
    pub status: SpanStatus,
}

/// `resourceSpans` document for one service.
pub fn export_trace_request(service_name: &str, spans: &[SpanRecord]) -> Value {
    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{
                    "key": "service.name",
                    "value": { "stringValue": service_name },
                }],
            },
            "scopeSpans": [{
                "scope": { "name": "runner" },
                "spans": spans.iter().map(span_json).collect::<Vec<_>>(),
            }],
        }],
    })
}

fn span_json(span: &SpanRecord) -> Value {
    let mut value = json!({
        "traceId": hex_encode(&span.trace_id),
        "spanId": hex_encode(&span.span_id),
        "name": span.name,
        "startTimeUnixNano": span.start_unix_nano.to_string(),
        "endTimeUnixNano": span.end_unix_nano.to_string(),
        "status": { "code": span.status as u8 },
    });
    if let Some(parent) = span.parent_span_id {
        value["parentSpanId"] = json!(hex_encode(&parent));
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_matches_the_otlp_json_shape() {
        let span = SpanRecord {
            name: "job".to_string(),
            trace_id: [1u8; 16],
            span_id: [2u8; 8],
            parent_span_id: Some([3u8; 8]),
            start_unix_nano: 10,
            end_unix_nano: 20,
            status: SpanStatus::Ok,
        };
        let doc = export_trace_request("runner", &[span]);
        let exported = &doc["resourceSpans"][0];
        assert_eq!(
            exported["resource"]["attributes"][0]["value"]["stringValue"],
            "runner"
        );
        let body = &exported["scopeSpans"][0]["spans"][0];
        assert_eq!(body["traceId"], "01".repeat(16));
        assert_eq!(body["spanId"], "02".repeat(8));
        assert_eq!(body["parentSpanId"], "03".repeat(8));
        assert_eq!(body["startTimeUnixNano"], "10");
        assert_eq!(body["endTimeUnixNano"], "20");
        assert_eq!(body["status"]["code"], 1);
        assert_eq!(body["name"], "job");
    }
}
