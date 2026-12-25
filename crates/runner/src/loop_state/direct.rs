//! Direct conversations (docs/direct-messages.md): the runner's part is
//! ROUTING. A conversation is an engine space with no overlay of its own, so
//! every effect that names one (a live frame, a Welcome, a join ask) is parked
//! by [`LoopState::drain`] and handed back to [`Engine::route_direct`] after the
//! handler that produced it, which turns it into envelopes on the spaces the two
//! people share. Nothing else here knows about conversations: the engine keeps
//! their records, outboxes and timers (`Engine::tick` resends and flushes).

use std::collections::BTreeSet;

use harmony_core_types::{IdentityId, SpaceId};
use harmony_engine::{DirectPolicy, DirectSummary, Effect, Engine, EngineEvent, EngineStep};
use tokio::sync::oneshot;

use super::{now_ms, LoopState};
use crate::{RunnerError, RunnerStore};

/// How many rounds of routing one handler may need (routing a step can only
/// produce envelopes on spaces that are not conversations, so one round is
/// normal; the bound only guards against a loop).
const MAX_ROUTE_ROUNDS: usize = 4;

/// The direct-conversation requests a [`crate::RunnerHandle`] sends.
pub enum DirectCommand {
    /// Open (or find) the conversation with `peer`; our own account opens the
    /// note to self.
    Start {
        peer: IdentityId,
        reply: oneshot::Sender<Result<SpaceId, RunnerError>>,
    },
    /// Accept a received request.
    Accept {
        conversation: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Delete a conversation or a request from this device.
    Remove {
        conversation: SpaceId,
        reply: oneshot::Sender<Result<(), RunnerError>>,
    },
    /// Every conversation and request, newest first.
    List {
        reply: oneshot::Sender<Vec<DirectSummary>>,
    },
    /// Replace who may reach us (blocked accounts, spaces closed to requests).
    SetPolicy {
        policy: DirectPolicy,
        reply: oneshot::Sender<()>,
    },
}

/// The conversations we hold (kept from the engine's events) and the effects
/// parked for routing.
#[derive(Default)]
pub(crate) struct DirectState {
    pub(crate) spaces: BTreeSet<SpaceId>,
    pub(crate) parked: Vec<Effect>,
}

impl DirectState {
    /// Whether `effect` names a conversation (and so must be routed).
    pub(crate) fn names_conversation(&self, effect: &Effect) -> bool {
        match effect {
            Effect::Broadcast(out) => self.spaces.contains(&out.space),
            Effect::KeyExchange(harmony_engine::KeyExchange::KeyPackage { space, .. })
            | Effect::KeyExchange(harmony_engine::KeyExchange::Welcome { space, .. }) => {
                self.spaces.contains(space)
            }
            _ => false,
        }
    }

    /// Keep the set of conversations in step with the engine's events.
    pub(crate) fn note_events(&mut self, events: &[EngineEvent]) {
        for event in events {
            match event {
                EngineEvent::DirectChanged(summary) => {
                    self.spaces.insert(summary.conversation.clone());
                }
                EngineEvent::DirectRemoved { conversation } => {
                    self.spaces.remove(conversation);
                }
                _ => {}
            }
        }
    }
}

impl LoopState {
    /// Learn the conversations the store revived (before any handler runs).
    pub(crate) fn load_direct<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        self.direct.spaces = engine
            .direct_conversations()
            .into_iter()
            .map(|s| s.conversation)
            .collect();
    }

    /// Route every parked conversation effect through the shared spaces and
    /// dispatch the result. Called after each loop handler.
    pub(crate) async fn route_parked_direct<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for _ in 0..MAX_ROUTE_ROUNDS {
            let parked = std::mem::take(&mut self.direct.parked);
            if parked.is_empty() {
                return;
            }
            // A conversation with a relay folder (borrowed from a shared space)
            // keeps its own frames there too, so the other side gets them with
            // nobody online; the upload then reports the send.
            let mut relayed = BTreeSet::new();
            for effect in &parked {
                if let Effect::Broadcast(out) = effect {
                    if let Some((&harmony_engine::TAG_LIVE, mls)) = out.frame.split_first() {
                        if self.depot_enqueue(&out.space, mls, out.origin.clone()) {
                            relayed.insert(out.space.clone());
                        }
                    }
                }
            }
            match engine.route_direct(parked, now_ms()) {
                Ok(mut step) => {
                    for effect in &mut step.effects {
                        if let Effect::Broadcast(out) = effect {
                            if out
                                .conversation
                                .as_ref()
                                .is_some_and(|c| relayed.contains(c))
                            {
                                out.origin = None;
                            }
                        }
                    }
                    self.drain(step).await
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not route a direct conversation's frames")
                }
            }
        }
        if !self.direct.parked.is_empty() {
            tracing::warn!(
                left = self.direct.parked.len(),
                "direct routing did not settle; dropping the rest"
            );
            self.direct.parked.clear();
        }
    }

    pub(crate) async fn on_direct_command<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        command: DirectCommand,
    ) {
        match command {
            DirectCommand::Start { peer, reply } => {
                let result = self.do_start_direct(engine, &peer).await;
                let _ = reply.send(result);
            }
            DirectCommand::Accept {
                conversation,
                reply,
            } => {
                let result = engine.accept_direct(&conversation, now_ms());
                let _ = reply.send(self.drain_result(result).await);
            }
            DirectCommand::Remove {
                conversation,
                reply,
            } => {
                let result = engine.remove_direct(&conversation);
                let _ = reply.send(self.drain_result(result).await);
            }
            DirectCommand::List { reply } => {
                let _ = reply.send(engine.direct_conversations());
            }
            DirectCommand::SetPolicy { policy, reply } => {
                engine.set_direct_policy(policy);
                let _ = reply.send(());
            }
        }
    }

    pub(crate) async fn do_start_direct<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        peer: &IdentityId,
    ) -> Result<SpaceId, RunnerError> {
        if let Some(existing) = engine.direct_with(peer) {
            return Ok(existing);
        }
        // The conversation id and its carrier key are fresh random values: the
        // engine has no RNG.
        let conversation = SpaceId(super::membership::random_bytes()?);
        let carrier_key = super::membership::random_bytes()?;
        let step = engine.start_direct(&conversation, carrier_key, peer, now_ms())?;
        self.drain(step).await;
        Ok(conversation)
    }

    async fn drain_result(
        &mut self,
        result: Result<EngineStep, harmony_engine::EngineError>,
    ) -> Result<(), RunnerError> {
        let step = result?;
        self.drain(step).await;
        Ok(())
    }
}
