use std::{ffi::OsStr, process::Output, sync::Arc};

use anyhow::Result;
use rig::{
    AgentRun, AgentRunner,
    agent::{PromptResponse, TypedRun},
    completion::{Message, PromptError},
};
use rig_tools::workspace::Workspace;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;

use super::container::Container;

/// Rig agent whose coding tools operate through its container's remote workspace.
pub struct Agent {
    container: Arc<Container>,
    inner: rig::Agent,
    workspace: Arc<dyn Workspace>,
}

impl Agent {
    /// Create an agent from its shared container and configured Rig agent.
    pub(super) fn new(
        container: Arc<Container>,
        inner: rig::Agent,
        workspace: Arc<dyn Workspace>,
    ) -> Self {
        Self {
            container,
            inner,
            workspace,
        }
    }

    /// Clone the container-backed workspace for additional Rig tools.
    ///
    /// Workspace I/O is synchronous; call it through `rig_tools::blocking` in async code.
    /// The workspace retains the container until its last owner is dropped.
    pub fn workspace(&self) -> Arc<dyn Workspace> {
        Arc::clone(&self.workspace)
    }

    /// Access Rig's prompt, streaming and tool APIs directly.
    ///
    /// Cloned Rig agents and in-flight tool calls retain the container until they are dropped.
    pub fn inner(&self) -> &rig::Agent {
        &self.inner
    }

    /// Start a Rig run, configurable before awaiting or streaming it.
    pub fn prompt(&self, prompt: impl Into<Message>) -> AgentRunner {
        self.inner.prompt(prompt)
    }

    /// Continue a saved Rig run using this agent's model, tools and container.
    pub fn resume(&self, run: AgentRun) -> AgentRunner {
        self.inner.resume(run)
    }

    /// Run with caller-owned history and append committed messages on success.
    pub async fn chat(
        &self,
        prompt: impl Into<Message> + Send,
        history: &mut Vec<Message>,
    ) -> Result<PromptResponse, PromptError> {
        self.inner.chat(prompt, history).await
    }

    /// Request structured output matching the JSON schema of `T`.
    pub fn prompt_typed<T>(&self, prompt: impl Into<Message>) -> TypedRun<T>
    where
        T: JsonSchema + DeserializeOwned + Send,
    {
        self.inner.prompt_typed(prompt)
    }

    /// Execute an argument vector in the container and capture its output and exit status.
    pub async fn cmd<I, S>(&self, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.container.exec(args).await
    }
}
