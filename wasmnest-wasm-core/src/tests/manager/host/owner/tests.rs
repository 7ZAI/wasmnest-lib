use super::*;

/// 造一个「属主停摆」的句柄：接收端握在用例手里不消费，队列由用例直接填
fn stalled_owner() -> (Arc<OwnerHandle>, mpsc::Receiver<OwnerMsg>) {
    let (tx, rx) = mpsc::channel(OWNER_QUEUE_CAP);
    let handle = Arc::new(OwnerHandle {
        plugin_id: "com.wasmnest.owner-test".to_string(),
        tx,
        join: StdMutex::new(None),
        alive: Arc::new(AtomicBool::new(true)),
        stats: Arc::new(OwnerStats::default()),
    });
    (handle, rx)
}

/// 把一条调用塞进队列而不等应答（模拟已排队的请求）
fn park(handle: &OwnerHandle) {
    let (reply, _requester) = oneshot::channel();
    handle
        .tx
        .try_send(OwnerMsg::Call {
            op: GuestOp::OnWorkerEvent {
                event_json: "{}".to_string(),
            },
            reply,
        })
        .expect("queue still has room");
}

fn worker_event(job_id: &str) -> GuestOp {
    GuestOp::OnWorkerEvent {
        event_json: format!(r#"{{"jobId":"{job_id}"}}"#),
    }
}

/// 队列满时两种门面的分野：默认门面立即显性拒绝（有界失败）；背压门面等到
/// 有空位才投递，投递后照常等应答——「不丢」是它与默认门面的全部区别
#[tokio::test]
async fn waiting_facade_blocks_on_a_full_queue_instead_of_rejecting() {
    let (handle, mut rx) = stalled_owner();
    for _ in 0..OWNER_QUEUE_CAP {
        park(&handle);
    }

    // 队列已满：默认门面立即拒绝，不占队列
    let rejected = handle.call(worker_event("rejected")).await;
    let rejected = rejected.expect_err("队列满时默认门面必须拒绝");
    assert!(
        rejected.to_string().contains("queue is full"),
        "拒绝原因必须是队列满，got: {rejected}"
    );

    // 背压门面：队列仍满时既不返回 Err 也不返回 Ok——在等空位
    let waiter = {
        let handle = Arc::clone(&handle);
        tokio::spawn(async move { handle.call_waiting(worker_event("waits")).await })
    };
    let mut waiter = waiter;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut waiter)
            .await
            .is_err(),
        "队列仍满时背压门面不得提前返回"
    );
    assert_eq!(
        handle.stats().queue_full,
        1,
        "背压门面等待空位不计入队列满拒绝"
    );

    // 属主开始消费：腾出一个空位后，等待中的投递排到队尾进入队列——它前面
    // 还有 OWNER_QUEUE_CAP - 1 条先到的请求，属主要取满一轮再多一条才到它
    let admitted = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..=OWNER_QUEUE_CAP {
                let OwnerMsg::Call { op, reply } = rx.recv().await.expect("owner takes a call")
                else {
                    panic!("expected a call message");
                };
                if matches!(op, GuestOp::OnWorkerEvent { ref event_json } if event_json.contains("waits")) {
                    return reply;
                }
            }
            panic!("the waiting call was never admitted");
        })
        .await;
    let reply = admitted.expect("the waiting call is admitted once room frees up");
    reply
        .send(Ok(GuestReply::Bool(true)))
        .expect("the waiter is still awaiting its reply");
    assert!(
        matches!(
            waiter.await.expect("waiter task joins"),
            Ok(GuestReply::Bool(true))
        ),
        "等到空位的那次投递必须成功送达"
    );
}
