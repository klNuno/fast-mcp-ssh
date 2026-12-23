//! Asks the user through the MCP client, in the two ways there are.
//!
//! Up to `2025-11-25` a server sends a request of its own and waits. From
//! `2026-07-28` servers no longer do: the call returns what it needs to know,
//! and the client sends it again with the answer.

use std::collections::BTreeMap;

use rmcp::RoleServer;
use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction, ElicitationSchema,
    InputRequest, InputRequiredResult, ProtocolVersion,
};
use rmcp::service::{ElicitationError, RequestContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate::Question;

pub enum Answer {
    Yes,
    /// Anything that is not a clear yes.
    No,
    /// The client cannot ask.
    Unable,
    /// The answer comes with the next call.
    Later(InputRequiredResult),
}

#[derive(Debug, Serialize, Deserialize, rmcp::schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Form {
    /// Type "yes" to run it.
    answer: String,
}

rmcp::elicit_safe!(Form);

pub async fn ask(
    ctx: &RequestContext<RoleServer>,
    answers: Option<&BTreeMap<String, Value>>,
    question: &Question,
) -> Answer {
    let returns_to_ask = ctx
        .protocol_version()
        .is_some_and(|v| v >= ProtocolVersion::V_2026_07_28);
    if !returns_to_ask {
        return match ctx.peer.elicit::<Form>(question.text.clone()).await {
            Ok(Some(form)) if form.is_yes() => Answer::Yes,
            Err(ElicitationError::CapabilityNotSupported) => Answer::Unable,
            Err(ElicitationError::Service(e)) => {
                tracing::warn!(error = %e, "the client did not ask");
                Answer::Unable
            }
            _ => Answer::No,
        };
    }
    if let Some(answer) = answers.and_then(|a| a.get(&question.key)) {
        return if is_yes(answer) {
            Answer::Yes
        } else {
            Answer::No
        };
    }
    let can_ask = ctx
        .client_capabilities()
        .and_then(|c| c.elicitation)
        .is_some_and(|e| e.supports_form());
    match request(&question.text) {
        Some(request) if can_ask => {
            let requests = [(question.key.clone(), request)].into_iter().collect();
            Answer::Later(InputRequiredResult::from_input_requests(requests))
        }
        _ => Answer::Unable,
    }
}

impl Form {
    fn is_yes(&self) -> bool {
        self.answer.trim().eq_ignore_ascii_case("yes")
    }
}

fn is_yes(answer: &Value) -> bool {
    let Ok(result) = serde_json::from_value::<ElicitResult>(answer.clone()) else {
        return false;
    };
    let form = result
        .content
        .and_then(|c| serde_json::from_value::<Form>(c).ok());
    result.action == ElicitationAction::Accept && form.is_some_and(|f| f.is_yes())
}

fn request(text: &str) -> Option<InputRequest> {
    Some(InputRequest::Elicitation(ElicitRequest::new(
        ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: text.to_string(),
            requested_schema: ElicitationSchema::from_type::<Form>().ok()?,
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_an_accepted_yes_is_a_yes() {
        let answer = |action, content| is_yes(&json!({ "action": action, "content": content }));
        assert!(answer("accept", json!({ "answer": "yes" })));
        assert!(answer("accept", json!({ "answer": "  YES \n" })));
        assert!(!answer("accept", json!({ "answer": "no" })));
        assert!(!answer("accept", json!({})));
        assert!(!answer("decline", json!({ "answer": "yes" })));
        assert!(!answer("cancel", json!(null)));
        assert!(!is_yes(&json!({ "not": "an answer" })));
    }

    #[test]
    fn the_client_gets_a_form_it_can_show() {
        let requests = [("k".to_string(), request("sure?").unwrap())];
        let result = InputRequiredResult::from_input_requests(requests.into_iter().collect());
        let wire = serde_json::to_value(result).unwrap();
        assert_eq!(wire["resultType"], "input_required");
        let request = &wire["inputRequests"]["k"];
        assert_eq!(request["method"], "elicitation/create");
        assert_eq!(request["params"]["message"], "sure?");
        let form = &request["params"]["requestedSchema"]["properties"];
        assert!(form["answer"].is_object());
    }
}
