//! Backpressure for the stdio transport.
//!
//! rmcp reads frames in a loop and spawns one task per request, without a bound. A client that
//! pipelines requests faster than they are answered could make the server hold an unbounded
//! backlog (measured before this wrapper: about 6 KB per pending request, 480 MiB at 80,000).
//!
//! `BoundedTransport` takes a permit before reading each frame. A request keeps its permit until
//! its response or error has been written, or until the client cancels it; any other
//! frame returns its permit at once. With every permit taken, the server stops reading stdin, so
//! the backlog stays in the client's pipe instead of in server memory.
//!
//! A request whose id is already in progress is answered at once with an "invalid request" error
//! and never reaches rmcp (audit F-03). rmcp answers only one of two requests that share an id,
//! so passing duplicates through leaked a permit per duplicate until the server stopped reading.
//!
//! A cancelled request returns its permit, but its id stays reserved until rmcp writes the
//! cancelled request's late response (security review F2). rmcp lets the handler finish after a
//! cancellation; if the id were free at once, a new request reusing it would receive the old
//! request's answer. At most `MAX_RESERVED` cancelled ids are kept, oldest dropped first.
use rmcp::{
    model::{ClientNotification, ErrorData, JsonRpcError, JsonRpcMessage, RequestId},
    service::{RoleServer, RxJsonRpcMessage, TxJsonRpcMessage},
    transport::Transport,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Cancelled ids kept reserved while their late responses may still be written.
pub const MAX_RESERVED: usize = 4096;

#[derive(Default)]
struct Ids {
    pending: HashMap<RequestId, Vec<OwnedSemaphorePermit>>,
    cancelled: HashSet<RequestId>,
    cancelled_order: VecDeque<RequestId>,
}

type Pending = Arc<Mutex<Ids>>;

pub struct BoundedTransport<T> {
    inner: T,
    permits: Arc<Semaphore>,
    pending: Pending,
}

impl<T> BoundedTransport<T> {
    pub fn new(inner: T, max_pending: usize) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(max_pending)),
            pending: Arc::default(),
        }
    }

    /// Permits currently free (for tests).
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

fn take(ids: &mut Ids, id: &RequestId) -> Option<OwnedSemaphorePermit> {
    let v = ids.pending.get_mut(id)?;
    let permit = v.pop();
    if v.is_empty() {
        ids.pending.remove(id);
    }
    permit
}

fn lock(p: &Pending) -> std::sync::MutexGuard<'_, Ids> {
    p.lock().unwrap_or_else(|e| e.into_inner())
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for BoundedTransport<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let id = match &item {
            JsonRpcMessage::Response(r) => Some(r.id.clone()),
            JsonRpcMessage::Error(e) => e.id.clone(),
            _ => None,
        };
        // Keep the request pending, and its permit taken, until the response is written: a
        // client that reads slowly also stops the server from reading more requests, and a
        // request that reuses the id before then is still treated as a duplicate.
        let pending = self.pending.clone();
        let write = self.inner.send(item);
        async move {
            let r = write.await;
            if let Some(id) = id {
                let mut ids = lock(&pending);
                drop(take(&mut ids, &id));
                // a late response to a cancelled request frees its id
                if ids.cancelled.remove(&id) {
                    ids.cancelled_order.retain(|x| x != &id);
                }
            }
            r
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        loop {
            let permit = self.permits.clone().acquire_owned().await.ok()?;
            let msg = self.inner.receive().await?;
            if let JsonRpcMessage::Request(r) = &msg {
                let duplicate = {
                    let mut ids = lock(&self.pending);
                    if ids.pending.contains_key(&r.id) || ids.cancelled.contains(&r.id) {
                        true
                    } else {
                        ids.pending.insert(r.id.clone(), vec![permit]);
                        return Some(msg);
                    }
                };
                if duplicate {
                    let err = ErrorData::invalid_request(
                        "a request with this id is already in progress",
                        None,
                    );
                    let reply = JsonRpcMessage::Error(JsonRpcError::new(Some(r.id.clone()), err));
                    // rmcp may drop this `receive` future at any await point, so the write runs
                    // as its own task; the permit is held until the error is written
                    let write = self.inner.send(reply);
                    tokio::spawn(async move {
                        let _ = write.await;
                        drop(permit);
                    });
                    continue;
                }
            }
            self.note(&msg);
            return Some(msg);
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

impl<T> BoundedTransport<T> {
    /// Non-request frames return their permit at once; a cancellation also returns the
    /// cancelled request's permit.
    fn note(&self, msg: &RxJsonRpcMessage<RoleServer>) {
        match msg {
            JsonRpcMessage::Request(_) => {}
            JsonRpcMessage::Notification(n) => {
                if let ClientNotification::CancelledNotification(c) = &n.notification {
                    if let Some(id) = &c.params.request_id {
                        let mut ids = lock(&self.pending);
                        if let Some(permit) = take(&mut ids, id) {
                            drop(permit);
                            if ids.cancelled.insert(id.clone()) {
                                ids.cancelled_order.push_back(id.clone());
                                if ids.cancelled_order.len() > MAX_RESERVED {
                                    if let Some(old) = ids.cancelled_order.pop_front() {
                                        ids.cancelled.remove(&old);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::{model::ServerResult, transport::async_rw::AsyncRwTransport};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn ping(id: i64) -> String {
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"ping\"}}\n")
    }

    #[tokio::test]
    async fn stops_reading_at_the_bound_and_resumes_after_a_response_is_written() {
        let (mut client, server_in) = tokio::io::duplex(1 << 16);
        let (server_out, _client_out) = tokio::io::duplex(1 << 16);
        let inner = AsyncRwTransport::<RoleServer, _, _>::new(server_in, server_out);
        let mut t = BoundedTransport::new(inner, 2);
        for id in 1..=3 {
            client.write_all(ping(id).as_bytes()).await.unwrap();
        }
        let a = t.receive().await.unwrap();
        let _b = t.receive().await.unwrap();
        assert_eq!(t.available(), 0);
        // third frame is waiting in the pipe, but no permit is free
        assert!(
            tokio::time::timeout(Duration::from_millis(200), t.receive())
                .await
                .is_err()
        );

        let JsonRpcMessage::Request(r) = a else {
            panic!("expected request")
        };
        let resp: TxJsonRpcMessage<RoleServer> =
            JsonRpcMessage::response(ServerResult::empty(()), r.id);
        t.send(resp).await.unwrap();
        assert_eq!(t.available(), 1);
        let c = tokio::time::timeout(Duration::from_secs(2), t.receive()).await;
        assert!(
            c.unwrap().is_some(),
            "reading resumes once a permit is returned"
        );
    }

    #[tokio::test]
    async fn cancellation_and_notifications_return_permits() {
        let (mut client, server_in) = tokio::io::duplex(1 << 16);
        let (server_out, _client_out) = tokio::io::duplex(1 << 16);
        let inner = AsyncRwTransport::<RoleServer, _, _>::new(server_in, server_out);
        let mut t = BoundedTransport::new(inner, 2);
        client.write_all(ping(7).as_bytes()).await.unwrap();
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":7}}\n")
            .await
            .unwrap();
        t.receive().await.unwrap();
        assert_eq!(t.available(), 1);
        t.receive().await.unwrap();
        assert_eq!(
            t.available(),
            2,
            "cancel releases the request's permit and its own"
        );
    }

    #[tokio::test]
    async fn a_duplicate_in_progress_id_is_answered_with_an_error_and_holds_no_permit() {
        let (mut client, server_in) = tokio::io::duplex(1 << 16);
        let (server_out, mut client_out) = tokio::io::duplex(1 << 16);
        let inner = AsyncRwTransport::<RoleServer, _, _>::new(server_in, server_out);
        let mut t = BoundedTransport::new(inner, 2);
        for id in [5, 5, 6] {
            client.write_all(ping(id).as_bytes()).await.unwrap();
        }
        let first = t.receive().await.unwrap();
        let JsonRpcMessage::Request(r) = &first else {
            panic!("expected request")
        };
        assert_eq!(r.id, RequestId::Number(5));
        // the duplicate 5 is answered here and skipped; the next message is 6
        let next = t.receive().await.unwrap();
        let JsonRpcMessage::Request(r) = &next else {
            panic!("expected request")
        };
        assert_eq!(r.id, RequestId::Number(6));
        assert_eq!(
            t.available(),
            0,
            "one permit each for 5 and 6, none for the duplicate"
        );
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut client_out, &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let line = String::from_utf8_lossy(&buf[..n]);
        assert!(
            line.contains("\"id\":5") && line.contains("-32600"),
            "{line}"
        );
        assert!(line.contains("already in progress"), "{line}");
    }
}
