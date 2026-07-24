use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn parse_evtx(data: &[u8]) -> String {
    let mut parser = match evtx::EvtxParser::from_buffer(data.to_vec()) {
        Ok(p) => p,
        Err(e) => return format!("{{\"error\":\"{}\"}}", e),
    };

    let mut records: Vec<serde_json::Value> = Vec::new();
    for record in parser.records_json_value() {
        match record {
            Ok(r) => {
                let mut obj = serde_json::Map::new();
                obj.insert("event_record_id".into(), serde_json::json!(r.event_record_id));
                obj.insert("timestamp".into(), serde_json::json!(r.timestamp.to_string()));
                obj.insert("data".into(), r.data);
                records.push(serde_json::Value::Object(obj));
            }
            Err(e) => {
                records.push(serde_json::json!({"error": format!("{}", e)}));
            }
        }
    }

    serde_json::to_string(&records).unwrap_or_else(|e| format!("{{\"error\":\"{}\"}}", e))
}
