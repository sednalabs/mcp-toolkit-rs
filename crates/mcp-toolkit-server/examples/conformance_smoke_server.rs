//! Loopback-only synthetic toolkit HTTP fixture for selected official scenarios.

#[cfg(feature = "http")]
mod fixture {
    use std::sync::Arc;

    use mcp_toolkit_server::http::LocalMcpHttpServerBuilder;
    use rmcp::{
        model::{
            CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
            PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
        },
        service::RequestContext,
        transport::streamable_http_server::StreamableHttpServerConfig,
        ErrorData as McpError, RoleServer, ServerHandler,
    };
    use serde_json::json;

    const SIMPLE: &str = "test_simple_text";
    const ERROR: &str = "test_error_handling";

    #[derive(Debug, Clone)]
    struct SmokeServer;

    impl ServerHandler for SmokeServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
                .with_instructions("Synthetic official conformance smoke fixture")
        }

        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, McpError> {
            Ok(ListToolsResult::with_all_items(vec![
                self.get_tool(ERROR).expect("fixture tool"),
                self.get_tool(SIMPLE).expect("fixture tool"),
            ]))
        }

        fn get_tool(&self, name: &str) -> Option<Tool> {
            let description = match name {
                SIMPLE => "Return fixed illustrative text.",
                ERROR => "Return an illustrative tool-level error.",
                _ => return None,
            };
            let schema = json!({"type": "object", "properties": {}});
            Some(Tool::new(
                name.to_owned(),
                description,
                Arc::new(schema.as_object()?.clone()),
            ))
        }

        async fn call_tool(
            &self,
            request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, McpError> {
            let result = match request.name.as_ref() {
                SIMPLE => CallToolResult::success(vec![ContentBlock::text(
                    "This is a simple text response for testing.",
                )]),
                ERROR => CallToolResult::error(vec![ContentBlock::text(
                    "This tool intentionally returns an error for testing",
                )]),
                _ => return Err(McpError::invalid_params("Unknown fixture tool", None)),
            };
            Ok(result.into())
        }
    }

    pub async fn serve() -> std::io::Result<()> {
        let router = LocalMcpHttpServerBuilder::new()
            .server_config(StreamableHttpServerConfig::default().with_json_response(true))
            .allowed_hosts(["127.0.0.1", "localhost"])
            .allowed_origins(["http://127.0.0.1:38471"])
            .build(|| Ok(SmokeServer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:38471").await?;
        axum::serve(listener, router).await
    }
}

#[cfg(feature = "http")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    fixture::serve().await
}

#[cfg(not(feature = "http"))]
fn main() {
    eprintln!("This conformance fixture requires --features http.");
}
