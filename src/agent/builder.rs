use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use rig::{DynModel, operation::Completion, tool::Tool};
use rig_tools::{
    Delete, Edit, List, Read, Search, Seen, Shell, Write,
    process::Launcher,
    remote::Remote,
    workspace::{Root, Workspace},
};

use crate::runtime::Runtime;

use super::{Agent, bash::Bash, container::Container};

type ToolFactory =
    Box<dyn FnOnce(Arc<dyn Workspace>, rig::AgentBuilder) -> rig::AgentBuilder + Send>;

/// Built-in Rig tools that can be enabled for an agent's container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultTool {
    Read,
    Write,
    Edit,
    List,
    Search,
    Delete,
    Shell,
}

/// Builder for an agent and its container configuration.
pub struct AgentBuilder {
    container: Container,
    rig: rig::AgentBuilder,
    tools: Vec<ToolFactory>,
    default_tools: Vec<DefaultTool>,
    default_tools_changed: bool,
}

impl AgentBuilder {
    /// Configure a model and rootfs, using the system cache directory for container storage and state.
    ///
    /// # Panics
    /// Panics if `dirs::cache_dir()` cannot resolve the system cache directory.
    pub fn new(model: impl Into<DynModel<Completion>>, rootfs: impl Into<PathBuf>) -> Self {
        let cache = dirs::cache_dir()
            .expect("Failed to resolve system cache directory")
            .join("yado");
        Self {
            container: Container::new(cache.join("storage"), cache.join("state"), rootfs),
            rig: rig::AgentBuilder::new(model),
            tools: Vec::new(),
            default_tools: vec![
                DefaultTool::Read,
                DefaultTool::Write,
                DefaultTool::Edit,
                DefaultTool::Shell,
            ],
            default_tools_changed: false,
        }
    }

    /// Override the runtime state path and writable container storage path, in that order.
    pub fn container(mut self, state: impl Into<PathBuf>, storage: impl Into<PathBuf>) -> Self {
        self.container.runtime_state = state.into();
        self.container.storage_path = storage.into();
        self
    }

    /// Configure Rig directly without duplicating its builder API.
    pub fn configure_rig(
        mut self,
        configure: impl FnOnce(rig::AgentBuilder) -> rig::AgentBuilder,
    ) -> Self {
        self.rig = configure(self.rig);
        self
    }

    /// Replace the enabled built-in tools; defaults to Read, Write, Edit and automatic Bash/sh selection.
    ///
    /// Calling this method disables automatic Bash selection: Shell always registers Rig's sh tool.
    /// An empty vector disables all built-in tools without affecting custom tools.
    pub fn default_tools(mut self, tools: Vec<DefaultTool>) -> Self {
        self.default_tools = tools;
        self.default_tools_changed = true;
        self
    }

    /// Construct and register a Rig tool using the container-backed workspace during spawn.
    ///
    /// The closure runs once after container startup. Tools must use the supplied workspace
    /// for container I/O; ordinary filesystem and subprocess APIs still access the host.
    pub fn tool<T, F>(mut self, factory: F) -> Self
    where
        T: Tool + 'static,
        F: FnOnce(Arc<dyn Workspace>) -> T + Send + 'static,
    {
        self.tools.push(Box::new(move |workspace, builder| {
            builder.tool(factory(workspace))
        }));
        self
    }

    /// Start the container and bind Rig's coding tools to its remote workspace.
    pub async fn spawn(mut self) -> Result<Agent> {
        self.container.spawn().await?;
        let container = Arc::new(self.container);
        let transport = container.runtime.transport(&container)?;
        let owner = Arc::clone(&container);
        let workspace: Arc<dyn Workspace> = Arc::new(Remote::new(
            container.id.clone().context("Container has no ID")?,
            transport,
            move || {
                // Every workspace clone must retain the container, not only its command-line ID.
                let _keep_alive = &owner;
                Launcher::default()
            },
        )?);
        let root = Root {
            workspace: Arc::clone(&workspace),
            base: container.cwd.clone(),
            confine: false,
        };
        let seen = Seen::default();
        let mut builder = self.rig;
        for tool in self.default_tools {
            builder = match tool {
                DefaultTool::Read => builder.tool(Read {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                DefaultTool::Write => builder.tool(Write {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                DefaultTool::Edit => builder.tool(Edit {
                    root: root.clone(),
                    seen: seen.clone(),
                }),
                DefaultTool::List => builder.tool(List { root: root.clone() }),
                DefaultTool::Search => builder.tool(Search { root: root.clone() }),
                DefaultTool::Delete => builder.tool(Delete { root: root.clone() }),
                DefaultTool::Shell => {
                    let shell = Shell {
                        workspace: Arc::clone(&workspace),
                        launcher: Launcher {
                            cwd: container.cwd.clone(),
                            ..Launcher::default()
                        },
                        ..Shell::default()
                    };
                    let bash = if self.default_tools_changed {
                        None
                    } else {
                        Bash::find(&container.base_rootfs.join("rootfs")).await?
                    };
                    match bash {
                        Some(executable) => builder.tool(Bash::new(shell, executable)),
                        None => builder.tool(shell),
                    }
                }
            };
        }
        for factory in self.tools {
            builder = factory(Arc::clone(&workspace), builder);
        }
        Ok(Agent::new(container, builder.build(), workspace))
    }

    /// Set the container process UID and GID instead of the default root user.
    pub fn user(mut self, uid: u32, gid: u32) -> Self {
        self.container.user = Some((uid, gid));
        self
    }

    /// Set an absolute working directory inside the container.
    pub fn cwd(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.cwd = Some(path.into());
        self
    }

    /// Add or override a container environment variable while preserving image defaults.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.container.env.insert(key.into(), value.into());
        self
    }

    /// Select one of the library's runtime backends, such as `crate::runtime::Crun`.
    #[allow(private_bounds)] // Runtime is internal; callers select the public backend structs.
    pub fn runtime(mut self, runtime: impl Runtime + 'static) -> Self {
        self.container.runtime = Box::new(runtime);
        self
    }

    /// Add a read-only mount from a host source to a container target.
    pub fn mount_ro(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.container.mount_ro(source, target);
        self
    }

    /// Add a read-write mount from a host source to a container target.
    pub fn mount_rw(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.container.mount_rw(source, target);
        self
    }

    /// Share the caller's network when enabled, or isolate networking when disabled.
    pub fn network(mut self, enabled: bool) -> Self {
        self.container.network = enabled;
        self
    }
}
