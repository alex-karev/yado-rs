use anyhow::{Result, ensure};
use serde_json::json;
use tokio::fs;
use yado_rs::{AgentBuilder, DefaultTool, cleanup, rootfs};

// Spawn an Alpine agent, execute a command and await its Drop-triggered cleanup.
#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn runs_command_in_alpine_agent() -> Result<()> {
    let mut temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    let storage = temp.path().join("containers");
    let runtime_state = temp.path().join("runtime");

    rootfs::build(
        rootfs::Source::Image("docker.io/library/alpine:3.22".into()),
        &base,
    )
    .await?;

    // Preserve files on failure rather than letting TempDir delete a mounted rootfs.
    temp.disable_cleanup(true);
    // The container test configures a model but never sends an LLM request.
    let model = yado_rs::rig::providers::openai::OpenAI::new("unused").completion("unused");
    let agent = AgentBuilder::new(model, &base)
        .default_tools(vec![
            DefaultTool::Read,
            DefaultTool::Write,
            DefaultTool::Edit,
            DefaultTool::List,
            DefaultTool::Search,
            DefaultTool::Delete,
            DefaultTool::Shell,
        ])
        .container(&runtime_state, &storage)
        .spawn()
        .await?;
    let result = agent
        .cmd(["/bin/sh", "-c", "printf 'hello from alpine'"])
        .await;
    // Exercise Rig's registered tools directly, without a model request.
    let path = temp.path().join("tool-only.txt");
    let tool_result: Result<()> = async {
        let tools = agent.inner().tool_server_handle().toolset();
        let mut context = yado_rs::rig::tool::ToolContext::default();
        for (name, args) in [
            (
                "write",
                json!({"path": path, "content": "hello from tools\n"}),
            ),
            ("read", json!({"path": path})),
            (
                "edit",
                json!({"path": path, "edits": [{"old_text": "hello", "new_text": "updated"}]}),
            ),
            ("list", json!({"path": temp.path()})),
            ("search", json!({"path": path, "pattern": "updated"})),
            ("shell", json!({"command": "printf 'shell ran'"})),
            ("delete", json!({"path": path})),
        ] {
            let result = tools.execute(name, args.to_string(), &mut context).await;
            ensure!(
                result.is_success(),
                "{name} tool failed: {:?}",
                result.output()
            );
            if name == "write" {
                ensure!(
                    !fs::try_exists(&path).await?,
                    "Tool wrote to the host filesystem"
                );
            }
        }
        Ok(())
    }
    .await;
    drop(agent);
    cleanup().await?;
    temp.disable_cleanup(false);

    tool_result?;
    let output = result?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stdout)?, "hello from alpine");
    assert!(fs::read_dir(&storage).await?.next_entry().await?.is_none());
    Ok(())
}
