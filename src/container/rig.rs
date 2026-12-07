use std::sync::Arc;

use anyhow::{Context, Result};
use rig::AgentBuilder;
use rig_tools::{Delete, Edit, List, Read, Search, Seen, Shell, Write, process::Launcher};

use super::Container;

/// Rig tools that can be registered against a container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RigTool {
    Read,
    Write,
    Edit,
    List,
    Search,
    Delete,
    Shell,
}

/// Add container-backed tools to a Rig agent builder.
///
/// Each call creates a shared workspace and `Seen` state for the selected tools.
/// Call once with all desired tools so read, write and edit share their state.
pub trait RigContainer: Sized {
    /// Register the selected tools using one container-backed workspace.
    fn container_tools(
        self,
        container: &Arc<Container>,
        tools: impl IntoIterator<Item = RigTool>,
    ) -> Result<Self>;
}

impl RigContainer for AgentBuilder {
    fn container_tools(
        mut self,
        container: &Arc<Container>,
        tools: impl IntoIterator<Item = RigTool>,
    ) -> Result<Self> {
        let mut tools = tools.into_iter().peekable();
        if tools.peek().is_none() {
            return Ok(self);
        }
        let root = container.rig_root()?;
        let seen = Seen::default();
        for tool in tools {
            self = match tool {
                RigTool::Read => self.tool(Read {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                RigTool::Write => self.tool(Write {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                RigTool::Edit => self.tool(Edit {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                RigTool::List => self.tool(List { root: root.clone() }),
                RigTool::Search => self.tool(Search { root: root.clone() }),
                RigTool::Delete => self.tool(Delete { root: root.clone() }),
                RigTool::Shell => self.tool(Shell {
                    workspace: Arc::clone(&root.workspace),
                    launcher: Launcher {
                        cwd: container.cwd.clone(),
                        ..Launcher::default()
                    },
                    ..Shell::default()
                }),
            };
        }
        Ok(self)
    }
}

impl Container {
    /// Create a Rig remote workspace backed by this container.
    ///
    /// The workspace and its clones retain the container until they are dropped.
    /// Its transport captures the current user, cwd and environment overrides; it
    /// does not track later changes. Creating a workspace does not check whether
    /// the container is running. Workspace operations are synchronous and should
    /// be run through `rig_tools::blocking` from async code.
    pub fn rig_workspace(self: &Arc<Self>) -> Result<rig_tools::remote::Remote> {
        let transport = self.transport()?;
        let id = self
            .id()
            .context("Container has not been spawned or has been destroyed")?;
        let owner = Arc::clone(self);
        Ok(rig_tools::remote::Remote::new(id, transport, move || {
            let _keep_alive = &owner;
            Launcher::default()
        })?)
    }

    /// Create a Rig file-tool root using the container's current cwd as its base.
    ///
    /// The root is unconfined and retains the container through its workspace.
    /// Its base and transport settings are snapshots taken at creation.
    pub fn rig_root(self: &Arc<Self>) -> Result<rig_tools::workspace::Root> {
        Ok(rig_tools::workspace::Root {
            workspace: Arc::new(self.rig_workspace()?),
            base: self.cwd.clone(),
            confine: false,
        })
    }
}
