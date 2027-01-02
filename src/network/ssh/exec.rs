use super::{off_the_reactor, MimicHandler};
use crate::logging::event::CommandSource;
use crate::network::scp::{ScpMode, ScpSink};
use russh::server::Session;
use russh::ChannelId;

const SCP_READY: u8 = 0;
const SCP_FAILURE_STATUS: i32 = 1;
impl MimicHandler {
    pub(super) fn start_scp(
        &mut self,
        channel: ChannelId,
        cmd: &str,
        mode: ScpMode,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        match mode {
            ScpMode::Sink { target, recursive } => {
                self.log_command(cmd, CommandSource::Exec, None);
                self.log_command(
                    &format!("[scp upload to {target}]"),
                    CommandSource::Transfer,
                    None,
                );
                // A second request on the same channel replaces the first.
                off_the_reactor(|| self.drain_unfinished_uploads());
                self.scp = Some(ScpSink::new(
                    target,
                    recursive,
                    self.config.max_upload_bytes,
                ));

                self.send(channel, vec![SCP_READY], session)
            }
            ScpMode::Source { path } => {
                self.log_command(cmd, CommandSource::Exec, Some(SCP_FAILURE_STATUS));
                let msg = format!("\x01scp: {path}: No such file or directory\n");
                self.send(channel, msg.into_bytes(), session)?;
                self.end_channel(channel, session, SCP_FAILURE_STATUS as u32)
            }
        }
    }

    pub(super) async fn run_exec(
        &mut self,
        channel: ChannelId,
        cmd: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.shell().interactive = false;
        let mut result = off_the_reactor(|| self.shell().execute(cmd));

        if let Some(finished) = off_the_reactor(|| self.shell().finish_heredoc_at_eof()) {
            self.log_closed_heredoc();
            result = finished;
        }

        self.shell().pending = None;

        self.log_command(cmd, CommandSource::Exec, Some(result.status));
        self.respond(channel, &result, session).await?;
        self.end_channel(channel, session, result.status as u32)
    }
}
