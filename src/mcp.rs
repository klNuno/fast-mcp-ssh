//! The MCP server: one process per session, over stdin and stdout.

use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, ListToolsResult, PaginatedRequestParams, ProgressNotificationParam,
    ProtocolVersion, ResultType, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{Instant, interval_at, timeout};
use tokio_util::sync::CancellationToken;

use crate::config::ConfigFile;
use crate::confirm::{self, Answer};
use crate::error::{Error, Result};
use crate::exec::Status;
use crate::tools::{self, ExecCall, Reply, Tools};

/// A client hears of a long call after this long, then at this pace.
const FIRST_NEWS: Duration = Duration::from_secs(3);
const NEWS: Duration = Duration::from_secs(10);
/// How long a client may keep the list of tools: it only changes with the
/// config and the binary.
const LIST_TTL_MS: u64 = 3_600_000;
/// Once the client has closed stdin: what a call under way has to end, then
/// what the commands left running have to stop. A client kills after 3 s.
const LAST_CALLS: Duration = Duration::from_millis(1500);
const LAST_JOBS: Duration = Duration::from_millis(500);

#[derive(Clone)]
struct Server {
    tools: Arc<Tools>,
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::from_build_env())
            // The answer to a client whose version is not known here.
            .with_protocol_version(ProtocolVersion::LATEST)
            .with_instructions(instructions())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let hints = ctx
            .protocol_version()
            .is_some_and(|v| v >= ProtocolVersion::V_2026_07_28);
        Ok(ListToolsResult {
            result_type: Some(ResultType::COMPLETE),
            tools: self.tools.list(),
            ttl_ms: hints.then_some(LIST_TTL_MS),
            cache_scope: hints.then_some(CacheScope::Private),
            ..ListToolsResult::default()
        })
    }

    /// What goes wrong is text for the model, never a protocol error: some
    /// clients show those to nobody.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let call = async {
            tokio::select! {
                done = self.call(request, &ctx) => done,
                // Dropping the call stops its command.
                () = ctx.ct.cancelled() => Err(Error::failed("cancelled")),
            }
        };
        let done = self.tools.client.work.track_future(call).await;
        Ok(done.unwrap_or_else(|e| CallToolResult::error(vec![ContentBlock::text(e.text)]).into()))
    }
}

impl Server {
    async fn call(
        &self,
        request: CallToolRequestParams,
        ctx: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse> {
        let tools = &self.tools;
        let args = request.arguments.unwrap_or_default();
        let patient = ctx.meta.get_progress_token().is_some();
        let status = Status::default();
        let reply = match request.name.as_ref() {
            "exec" => {
                let call: ExecCall = tools::read("exec", args)?;
                if let Some(question) = tools.check(&call)? {
                    match confirm::ask(ctx, request.input_responses.as_ref(), &question).await {
                        Answer::Yes => tools.approve(&question),
                        Answer::No => return Err(question.refused()),
                        Answer::Unable => return Err(question.unanswered()),
                        Answer::Later(result) => return Ok(result.into()),
                    }
                }
                with_news(ctx, &status, tools.exec(&call, patient, &status)).await?
            }
            "job" => {
                let call = tools::read("job", args)?;
                with_news(ctx, &status, tools.job(&call, patient, &status)).await?
            }
            "forward" => tools.forward(&tools::read("forward", args)?).await?,
            other => {
                return Err(Error::usage(format!(
                    "no tool '{other}': `exec` runs commands and copies files, with `put` \
                     {{\"local\": \"remote\"}} before the command and `get` {{\"remote\": \
                     \"local\"}} after it. `job` waits for the long ones, `forward` opens a port"
                )));
            }
        };
        Ok(result(reply).into())
    }
}

fn result(reply: Reply) -> CallToolResult {
    let mut content = Vec::new();
    if !reply.text.is_empty() || reply.images.is_empty() {
        content.push(ContentBlock::text(reply.text));
    }
    for (data, mime) in reply.images {
        content.push(ContentBlock::image(BASE64.encode(data), mime));
    }
    CallToolResult::success(content)
}

/// Tells the client now and then how a call is going. It keeps the call alive
/// there, and shows the user what the agent waits for.
async fn with_news<T>(
    ctx: &RequestContext<RoleServer>,
    status: &Status,
    work: impl Future<Output = T>,
) -> T {
    let Some(token) = ctx.meta.get_progress_token() else {
        return work.await;
    };
    let mut work = pin!(work);
    let mut news = interval_at(Instant::now() + FIRST_NEWS, NEWS);
    let mut count = 0.0;
    loop {
        tokio::select! {
            done = &mut work => return done,
            _ = news.tick() => {
                count += 1.0;
                let news = ProgressNotificationParam::new(token.clone(), count)
                    .with_message(status.get());
                let _ = ctx.peer.notify_progress(news).await;
            }
        }
    }
}

fn instructions() -> String {
    let program = std::env::current_exe().map_or_else(
        |_| env!("CARGO_PKG_NAME").to_string(),
        |path| path.display().to_string(),
    );
    format!(
        "Do a whole task in one `exec` when you can: `put` the files, run, `get` the results.\n\
         In a script, `{program} exec HOST 'command'` and `{program} copy SRC HOST:DST` go \
         through the same hosts and guards: use them instead of ssh, scp and rsync."
    )
}

/// Serves one client until it leaves.
pub async fn serve(config: Arc<ConfigFile>) -> Result<()> {
    let tools = Arc::new(Tools::new(config));
    let server = Server {
        tools: Arc::clone(&tools),
    };
    let (stdin, stdout) = rmcp::transport::stdio();
    let gone = CancellationToken::new();
    let stdin = Watched {
        inner: stdin,
        ended: gone.clone(),
    };
    let service = match server.serve((stdin, stdout)).await {
        Ok(service) => service,
        // It left before saying anything.
        Err(_) if gone.is_cancelled() => return Ok(()),
        Err(e) => return Err(Error::failed(e.to_string())),
    };
    let calls = service.cancellation_token();
    let mut waiting = pin!(service.waiting());
    tokio::select! {
        _ = &mut waiting => {}
        () = leaving(&gone) => drop(timeout(LAST_CALLS, waiting).await),
    }
    calls.cancel();
    tools.client.shut_down(LAST_JOBS).await;
    Ok(())
}

/// The client closed stdin, or the system wants this process to end.
async fn leaving(gone: &CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                () = gone.cancelled() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    gone.cancelled().await;
}

/// stdin, and the news of its end.
struct Watched<R> {
    inner: R,
    ended: CancellationToken,
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(read) = &polled
            && (read.is_err() || buf.filled().len() == before)
        {
            self.ended.cancel();
        }
        polled
    }
}
