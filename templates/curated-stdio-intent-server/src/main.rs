use std::num::NonZeroUsize;

use curated_stdio_intent_server::{IntentServer, IntentServerConfig};
use mcp_toolkit::client_config::{render_executable_client_config, ClientConfigFormat};
use mcp_toolkit::doctor::inspect_project;
use mcp_toolkit::server::tools::{
    render_tool_surface_command, render_tool_surface_help, tool_surface_command_from_env,
    ToolSurfaceCommand,
};

const BINARY_NAME: &str = "curated-stdio-intent-server";

type MainResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::main]
async fn main() -> MainResult<()> {
    match tool_surface_command_from_env() {
        Ok(ToolSurfaceCommand::Serve) => serve().await,
        Ok(ToolSurfaceCommand::Help) => {
            print!("{}", render_tool_surface_help(BINARY_NAME));
            Ok(())
        }
        Ok(ToolSurfaceCommand::Doctor) => print_doctor(),
        Ok(ToolSurfaceCommand::PrintClientConfig) => print_client_config(),
        Ok(command) => print_tool_surface(command),
        Err(message) => {
            eprintln!("{message}");
            eprint!("{}", render_tool_surface_help(BINARY_NAME));
            std::process::exit(2);
        }
    }
}

async fn serve() -> MainResult<()> {
    let server = IntentServer::new(IntentServerConfig::from_env())?;
    let mut builder = mcp_toolkit::server::stdio::StdioServerBuilder::new();
    match std::env::var("EXAMPLE_MCP_STDIO_MAX_LINE_BYTES") {
        Ok(value) => {
            let limit = value
                .parse::<NonZeroUsize>()
                .map_err(|_| "EXAMPLE_MCP_STDIO_MAX_LINE_BYTES must be a positive integer")?;
            builder = builder.with_max_line_length(limit);
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("EXAMPLE_MCP_STDIO_MAX_LINE_BYTES must be a positive integer".into());
        }
    }
    builder.serve(server).await?;
    Ok(())
}

fn print_doctor() -> MainResult<()> {
    let report = inspect_project(std::env::current_dir()?);
    print!("{}", report.render());
    if report.ready() {
        Ok(())
    } else {
        std::process::exit(2);
    }
}

fn print_client_config() -> MainResult<()> {
    const PROFILE_ENV: &str = "EXAMPLE_MCP_TOOL_PROFILE";
    // This also works after copying just the binary, from any working directory.
    // Render a public safe default, never the caller's environment values.
    print!(
        "{}",
        render_executable_client_config(
            BINARY_NAME,
            &std::env::current_exe()?,
            ClientConfigFormat::CodexToml,
            &[(PROFILE_ENV, "read_only")],
        )?
    );
    Ok(())
}

fn print_tool_surface(command: ToolSurfaceCommand) -> MainResult<()> {
    let (server, profile_key) = server_for_active_profile()?;
    let tools = server.tool_schema_snapshot_for_profile(&profile_key)?;
    if let Some(output) = render_tool_surface_command(command, &tools)? {
        print!("{output}");
    }
    Ok(())
}

fn server_for_active_profile() -> MainResult<(IntentServer, String)> {
    let config = IntentServerConfig::from_env();
    let profile_key = config.tool_profile.clone();
    Ok((IntentServer::new(config)?, profile_key))
}
