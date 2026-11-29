//! The agent's approval bridge: a synthetic [`Channel`] that asks the turn's
//! originating back-channel first, falling back to a deterministic fan-out over
//! every registered `ask_user` back-channel when the origin is unknown.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use crate::agent::agent::{RoutedApproval, resolve_routed_approval};
use crate::tools::PerToolChannelHandle;
use zeroclaw_api::channel::{
    AttributedApprovalResponse, Channel, ChannelApprovalRequest, ChannelMessage, SendMessage,
};

pub(crate) struct AskUserApprovalBridge {
    handles: PerToolChannelHandle,
    route: Option<zeroclaw_config::autonomy::ApprovalRoute>,
    origin: Option<String>,
}

impl AskUserApprovalBridge {
    pub(crate) fn new(
        handles: PerToolChannelHandle,
        route: Option<zeroclaw_config::autonomy::ApprovalRoute>,
        origin: Option<String>,
    ) -> Self {
        Self {
            handles,
            route,
            origin,
        }
    }
}

impl ::zeroclaw_api::attribution::Attributable for AskUserApprovalBridge {
    fn role(&self) -> ::zeroclaw_api::attribution::Role {
        ::zeroclaw_api::attribution::Role::Channel(::zeroclaw_api::attribution::ChannelKind::Cli)
    }
    fn alias(&self) -> &str {
        "agent-approval-bridge"
    }
}

#[async_trait::async_trait]
impl Channel for AskUserApprovalBridge {
    fn name(&self) -> &str {
        "agent-approval-bridge"
    }

    async fn send(&self, _message: &SendMessage) -> anyhow::Result<()> {
        Ok(())
    }

    async fn listen(&self, _tx: tokio::sync::mpsc::Sender<ChannelMessage>) -> anyhow::Result<()> {
        Ok(())
    }

    /// Non-attributed entry point, kept for trait completeness: delegates to
    /// [`Self::request_approval_attributed`] and drops the attribution so the
    /// fan-out logic lives in exactly one place.
    async fn request_approval(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
    ) -> anyhow::Result<Option<zeroclaw_api::channel::ChannelApprovalResponse>> {
        Ok(self
            .request_approval_attributed(recipient, request)
            .await?
            .map(|attributed| attributed.response))
    }

    async fn request_approval_attributed(
        &self,
        recipient: &str,
        request: &ChannelApprovalRequest,
    ) -> anyhow::Result<Option<AttributedApprovalResponse>> {
        let all_channels: Vec<(String, Arc<dyn Channel>)> = self
            .handles
            .read()
            .iter()
            .map(|(name, channel)| (name.clone(), Arc::clone(channel)))
            .collect();

        let origin_handle = self
            .origin
            .as_ref()
            .and_then(|origin| all_channels.iter().find(|(key, _)| key == origin).cloned());

        let inherited_route = if origin_handle.is_some() {
            false
        } else if let Some(route) = &self.route {
            match resolve_routed_approval(&self.handles, route, recipient, request).await {
                RoutedApproval::Decided {
                    response,
                    decider,
                    source,
                } => {
                    return Ok(Some(
                        AttributedApprovalResponse::from_runtime(response, source)
                            .with_decider_opt(decider),
                    ));
                }
                RoutedApproval::Fallthrough => true,
            }
        } else {
            false
        };

        let mut sorted_keys: Vec<String> =
            all_channels.iter().map(|(key, _)| key.clone()).collect();
        sorted_keys.sort();
        let registry_order: Vec<String> = all_channels.iter().map(|(key, _)| key.clone()).collect();
        let channel_identities: Vec<serde_json::Value> = all_channels
            .iter()
            .map(|(key, channel)| {
                serde_json::json!({
                    "key": key,
                    "name": channel.name(),
                    "alias": ::zeroclaw_api::attribution::Attributable::alias(channel.as_ref()),
                    "ptr": format!("{:p}", Arc::as_ptr(channel)),
                })
            })
            .collect();

        let channels: Vec<(String, Arc<dyn Channel>)> = if let Some(origin) = origin_handle.clone()
        {
            vec![origin]
        } else {
            let mut seen = HashSet::new();
            let mut deduped = all_channels;
            deduped.sort_by(|a, b| a.0.cmp(&b.0));
            deduped.retain(|(_, channel)| seen.insert(format!("{:p}", Arc::as_ptr(channel))));
            deduped
        };

        ::zeroclaw_log::approval_trace!(
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Dispatch)
                .with_category(::zeroclaw_log::EventCategory::Channel)
                .with_attrs(::serde_json::json!({
                    "stage": "bridge_fanout_begin",
                    "tool": request.tool_name,
                    "recipient": recipient,
                    "origin_key": self.origin,
                    "origin_resolved": origin_handle.as_ref().map(|(key, _)| key.clone()),
                    "selected_keys": channels.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>(),
                    "route": self.route.as_ref().map(|r| serde_json::json!({
                        "approver_channel": r.approver_channel,
                        "approver_recipient": r.approver_recipient,
                        "on_no_approver": format!("{:?}", r.on_no_approver),
                        "timeout_secs": r.timeout_secs,
                    })),
                    "inherited_route": inherited_route,
                    "sorted_keys": sorted_keys,
                    "registry_order": registry_order,
                    "channels": channel_identities,
                })),
            "approval trace: bridge starting channel fan-out"
        );
        if channels.is_empty() {
            return Ok(Some(AttributedApprovalResponse::from_runtime(
                zeroclaw_api::channel::ChannelApprovalResponse::Deny,
                zeroclaw_api::channel::ApprovalSource::Unavailable,
            )));
        }
        let mut saw_error = false;
        for (channel_name, channel) in &channels {
            let started = Instant::now();
            // Ask for the ATTRIBUTED response, not the legacy one: a back-channel
            // that synthesizes `Some(Deny)` on timeout reports that provenance
            // here, and calling `request_approval` would discard it and relabel
            // the runtime's deny as the operator's.
            let response = channel
                .request_approval_attributed(recipient, request)
                .await;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            ::zeroclaw_log::approval_trace!(
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_category(::zeroclaw_log::EventCategory::Channel)
                    .with_outcome(match &response {
                        Ok(Some(_)) => ::zeroclaw_log::EventOutcome::Success,
                        Ok(None) => ::zeroclaw_log::EventOutcome::Unknown,
                        Err(_) => ::zeroclaw_log::EventOutcome::Failure,
                    })
                    .with_attrs(::serde_json::json!({
                        "stage": "bridge_fanout_attempt",
                        "tool": request.tool_name,
                        "channel": channel_name,
                        "elapsed_ms": elapsed_ms,
                        "outcome": match &response {
                            Ok(Some(a)) => serde_json::json!({
                                "response": format!("{:?}", a.response),
                                "source": format!("{:?}", a.source),
                                "decider": a.decided_by.clone(),
                            }),
                            Ok(None) => serde_json::json!("abstained"),
                            Err(e) => serde_json::json!({ "error": format!("{}", e) }),
                        },
                    })),
                "approval trace: bridge fan-out attempt finished"
            );
            match response {
                // The deciding back-channel's name travels back on the response
                // itself, so a concurrent fan-out on the same bridge instance
                // cannot overwrite this call's attribution.
                Ok(Some(attributed)) => {
                    return Ok(Some(attributed.with_decider(channel_name.clone())));
                }
                Ok(None) => continue,
                Err(e) => {
                    saw_error = true;
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                            .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                            .with_attrs(::serde_json::json!({
                                "tool": request.tool_name,
                                "channel": channel_name,
                                "error": format!("{}", e),
                            })),
                        "channel approval request failed"
                    );
                }
            }
        }
        if inherited_route || saw_error {
            return Ok(Some(AttributedApprovalResponse::from_runtime(
                zeroclaw_api::channel::ChannelApprovalResponse::Deny,
                if saw_error {
                    zeroclaw_api::channel::ApprovalSource::Unreachable
                } else {
                    zeroclaw_api::channel::ApprovalSource::Unavailable
                },
            )));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::RwLock;
    use std::collections::HashMap;
    use zeroclaw_api::channel::ChannelApprovalResponse;

    /// A back-channel that approves only when the recipient matches its
    /// configured target, abstaining (`Ok(None)`) for anything else. Lets a
    /// test make a specific back-channel "win" a fan-out deterministically.
    struct RecipientScopedApprover {
        name: String,
        approves_recipient: String,
    }

    impl ::zeroclaw_api::attribution::Attributable for RecipientScopedApprover {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Channel(
                ::zeroclaw_api::attribution::ChannelKind::Cli,
            )
        }
        fn alias(&self) -> &str {
            &self.name
        }
    }

    #[async_trait::async_trait]
    impl Channel for RecipientScopedApprover {
        fn name(&self) -> &str {
            &self.name
        }
        async fn send(&self, _m: &SendMessage) -> anyhow::Result<()> {
            Ok(())
        }
        async fn listen(
            &self,
            _tx: tokio::sync::mpsc::Sender<ChannelMessage>,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn request_approval(
            &self,
            recipient: &str,
            _r: &ChannelApprovalRequest,
        ) -> anyhow::Result<Option<ChannelApprovalResponse>> {
            if recipient == self.approves_recipient {
                Ok(Some(ChannelApprovalResponse::Approve))
            } else {
                Ok(None)
            }
        }
    }

    fn approver(name: &str, approves_recipient: &str) -> Arc<dyn Channel> {
        Arc::new(RecipientScopedApprover {
            name: name.to_string(),
            approves_recipient: approves_recipient.to_string(),
        })
    }

    /// A back-channel whose prompt timed out, so it synthesizes `Some(Deny)`
    /// the way Discord / Matrix / Telegram / Slack / the gateway WS all do.
    struct TimedOutApprover {
        name: String,
    }

    impl ::zeroclaw_api::attribution::Attributable for TimedOutApprover {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Channel(
                ::zeroclaw_api::attribution::ChannelKind::Cli,
            )
        }
        fn alias(&self) -> &str {
            &self.name
        }
    }

    #[async_trait::async_trait]
    impl Channel for TimedOutApprover {
        fn name(&self) -> &str {
            &self.name
        }
        async fn send(&self, _m: &SendMessage) -> anyhow::Result<()> {
            Ok(())
        }
        async fn listen(
            &self,
            _tx: tokio::sync::mpsc::Sender<ChannelMessage>,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn request_approval_attributed(
            &self,
            _recipient: &str,
            _r: &ChannelApprovalRequest,
        ) -> anyhow::Result<Option<zeroclaw_api::channel::AttributedApprovalResponse>> {
            Ok(Some(
                zeroclaw_api::channel::AttributedApprovalResponse::from_runtime(
                    ChannelApprovalResponse::Deny,
                    zeroclaw_api::channel::ApprovalSource::TimedOut,
                ),
            ))
        }
    }

    /// The fan-out must not launder a back-channel's synthesized timeout into an
    /// operator decision.
    ///
    /// This is the regression: the bridge used to call the legacy
    /// `request_approval`, which returns a bare `Some(Deny)` that is
    /// indistinguishable from a real "no", and then stamped `Operator` on it.
    /// The gate then told the model "Denied by user." for a prompt no human
    /// ever saw. The bridge now asks for the attributed response and forwards
    /// the provenance untouched, adding only the deciding channel's name.
    #[tokio::test]
    async fn fanout_preserves_a_backchannel_synthesized_timeout() {
        let bridge = AskUserApprovalBridge::new(
            handles_with(vec![Arc::new(TimedOutApprover {
                name: "discord".to_string(),
            })]),
            None,
            None,
        );

        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap()
            .expect("a synthesized deny is still a response");

        assert_eq!(decided.response, ChannelApprovalResponse::Deny);
        assert_eq!(
            decided.source,
            zeroclaw_api::channel::ApprovalSource::TimedOut,
            "the back-channel's runtime provenance must survive the fan-out"
        );
        assert!(decided.source.is_runtime_fail_closed());
        assert_eq!(
            decided.decided_by.as_deref(),
            Some("discord"),
            "the fan-out still names which surface produced the outcome"
        );
    }

    /// The complement: a back-channel that a person actually answered still
    /// reports `Operator`, so the fix does not simply blanket-neutralize every
    /// denial.
    #[tokio::test]
    async fn fanout_keeps_operator_provenance_for_a_real_answer() {
        let bridge =
            AskUserApprovalBridge::new(handles_with(vec![approver("acp", "user-A")]), None, None);

        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap()
            .expect("a back-channel approved");

        assert_eq!(
            decided.source,
            zeroclaw_api::channel::ApprovalSource::Operator
        );
        assert!(!decided.source.is_runtime_fail_closed());
    }

    fn handles_with(channels: Vec<Arc<dyn Channel>>) -> PerToolChannelHandle {
        let map: HashMap<String, Arc<dyn Channel>> = channels
            .into_iter()
            .map(|c| (c.name().to_string(), c))
            .collect();
        Arc::new(RwLock::new(map))
    }

    fn req() -> ChannelApprovalRequest {
        ChannelApprovalRequest {
            tool_name: "shell".to_string(),
            arguments_summary: "ls".to_string(),
            raw_arguments: None,
            position: None,
        }
    }

    #[tokio::test]
    async fn attributes_decision_to_the_backchannel_that_answered() {
        // "ws" abstains for this recipient and "acp" approves it, so the
        // attribution must name "acp" — proving the deciding surface travels
        // with the response rather than defaulting to the bridge's own name.
        let bridge = AskUserApprovalBridge::new(
            handles_with(vec![approver("ws", "nobody"), approver("acp", "user-A")]),
            None,
            None,
        );

        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap()
            .expect("a back-channel approved");

        assert_eq!(decided.response, ChannelApprovalResponse::Approve);
        assert_eq!(decided.decided_by.as_deref(), Some("acp"));
    }

    #[tokio::test]
    async fn origin_channel_is_asked_instead_of_other_backchannels() {
        let bridge = AskUserApprovalBridge::new(
            handles_with(vec![
                approver("wss", "nobody"),
                approver("discord", "user-A"),
            ]),
            None,
            Some("wss".to_string()),
        );

        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap();

        assert!(
            decided.is_none(),
            "the wss turn must not be decided by the Discord back-channel"
        );
    }

    #[tokio::test]
    async fn origin_channel_takes_precedence_over_a_configured_route() {
        let bridge = AskUserApprovalBridge::new(
            handles_with(vec![approver("wss", "nobody"), approver("ops", "operator")]),
            Some(zeroclaw_config::autonomy::ApprovalRoute {
                approver_channel: "ops".into(),
                approver_recipient: Some("operator".into()),
                on_no_approver: zeroclaw_config::autonomy::OnNoApprover::Deny,
                timeout_secs: 1,
            }),
            Some("wss".to_string()),
        );

        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap();

        assert!(
            decided.is_none(),
            "the originating channel wins over a static approval route"
        );
    }

    #[tokio::test]
    async fn concurrent_fanouts_keep_their_own_attribution() {
        let bridge = Arc::new(AskUserApprovalBridge::new(
            handles_with(vec![
                approver("chan-A", "user-A"),
                approver("chan-B", "user-B"),
            ]),
            None,
            None,
        ));

        let bridge_a = Arc::clone(&bridge);
        let bridge_b = Arc::clone(&bridge);
        let (ra, rb) = tokio::join!(
            zeroclaw_spawn::spawn!(async move {
                bridge_a
                    .request_approval_attributed("user-A", &req())
                    .await
                    .unwrap()
            }),
            zeroclaw_spawn::spawn!(async move {
                bridge_b
                    .request_approval_attributed("user-B", &req())
                    .await
                    .unwrap()
            }),
        );

        let ra = ra.unwrap().expect("chan-A approved user-A");
        let rb = rb.unwrap().expect("chan-B approved user-B");
        assert_eq!(ra.decided_by.as_deref(), Some("chan-A"));
        assert_eq!(rb.decided_by.as_deref(), Some("chan-B"));
    }

    #[tokio::test]
    async fn all_backchannels_abstain_yields_no_decision() {
        let bridge =
            AskUserApprovalBridge::new(handles_with(vec![approver("ws", "nobody")]), None, None);
        assert!(
            bridge
                .request_approval_attributed("user-A", &req())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn empty_backchannel_registry_fails_closed() {
        let bridge = AskUserApprovalBridge::new(handles_with(vec![]), None, None);
        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap()
            .expect("an empty registry must become a runtime denial");

        assert_eq!(decided.response, ChannelApprovalResponse::Deny);
        assert_eq!(
            decided.source,
            zeroclaw_api::channel::ApprovalSource::Unavailable
        );
    }

    #[tokio::test]
    async fn inherited_route_fails_closed_when_all_originators_abstain() {
        let bridge = AskUserApprovalBridge::new(
            handles_with(vec![approver("ws", "nobody")]),
            Some(zeroclaw_config::autonomy::ApprovalRoute {
                approver_channel: "ops".into(),
                approver_recipient: Some("operator".into()),
                on_no_approver: zeroclaw_config::autonomy::OnNoApprover::InheritOriginator,
                timeout_secs: 1,
            }),
            None,
        );
        let decided = bridge
            .request_approval_attributed("user-A", &req())
            .await
            .unwrap()
            .expect("an exhausted inherited route must become a runtime denial");

        assert_eq!(decided.response, ChannelApprovalResponse::Deny);
        assert_eq!(
            decided.source,
            zeroclaw_api::channel::ApprovalSource::Unavailable
        );
        assert!(decided.decided_by.is_none());
    }
}
