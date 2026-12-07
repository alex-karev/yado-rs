#![cfg(feature = "rig")]

use std::sync::Arc;

use anyhow::{Result, ensure};
use rig::{AgentBuilder, providers::openai::OpenAI, tool::ToolContext};
use serde_json::json;
use yado_rs::{ContainerBuilder, ContainerSource, RigContainer, RigTool, build_rootfs, cleanup};

#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn rig_tools_work_in_alpine_container() -> Result<()> {
    let mut temp = tempfile::tempdir()?;
    temp.disable_cleanup(true);
    let rootfs = build_rootfs(
        ContainerSource::Image("docker.io/library/alpine:3.22".into()),
        temp.path().join("bundle"),
    )
    .await?;
    let container = Arc::new(
        ContainerBuilder::new(rootfs)
            .keep_alive()
            .cwd("/tmp")
            .runtime_state(temp.path().join("state"))
            .storage_path(temp.path().join("storage"))
            .spawn()
            .await?,
    );

    let result: Result<()> = async {
        // The model is never called; tools are dispatched through the agent registry.
        let model = OpenAI::new("unused").completion("unused");
        let agent = AgentBuilder::new(model).container_tools(&container, [
            RigTool::Read, RigTool::Write, RigTool::Edit, RigTool::List,
            RigTool::Search, RigTool::Delete, RigTool::Shell,
        ])?.build();
        let tools = agent.tool_server_handle().toolset();
        let call = async |name: &str, args: serde_json::Value| -> Result<String> {
            let result = tools.execute(name, args.to_string(), &mut ToolContext::new()).await;
            ensure!(result.is_success(), "{name} failed: {:?}, {}", result, result.output().as_text().unwrap_or("<non-text output>"));
            Ok(result.output().as_text().unwrap_or("").to_owned())
        };

        call("write", json!({"path":"/tmp/rig-test.txt", "content":"hello alpine\n"})).await?;
        ensure!(call("read", json!({"path":"/tmp/rig-test.txt"})).await?.contains("hello alpine"));
        call("edit", json!({"path":"/tmp/rig-test.txt", "edits":[{"old_text":"hello", "new_text":"goodbye"}]})).await?;
        ensure!(call("read", json!({"path":"/tmp/rig-test.txt"})).await?.contains("goodbye alpine"));
        ensure!(call("list", json!({"path":"/tmp"})).await?.contains("rig-test.txt"));
        ensure!(call("search", json!({"path":"/tmp/rig-test.txt", "pattern":"goodbye"})).await?.contains("goodbye"));
        ensure!(call("shell", json!({"command":"printf shell-ok"})).await?.contains("shell-ok"));
        call("delete", json!({"path":"/tmp/rig-test.txt"})).await?;
        let output = container.exec(["/bin/sh", "-c", "test ! -e /tmp/rig-test.txt"]).await?;
        ensure!(output.status.success(), "delete did not remove the file");
        Ok(())
    }.await;
    drop(container);
    let cleanup_result = cleanup().await;
    if result.is_ok() && cleanup_result.is_ok() {
        temp.disable_cleanup(false);
    }
    result?;
    cleanup_result?;
    Ok(())
}
