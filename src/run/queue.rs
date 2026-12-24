//! Bounded, ordered worker queue for parallel runs.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::results::RunFailure;

/// Run `work` for every index in `0..count` on up to `jobs` threads, each taking the next index as
/// soon as it is free, and return the values in index order.
///
/// Each thread also owns an `S`, starting at its default, that `work` can use to carry resources from
/// one index to the next.
///
/// After cancellation, an error, or a panic no further index starts; work already in flight finishes
/// and the error with the lowest index is returned.
pub(super) fn run_queue<S: Default, T: Send>(
    count: usize,
    jobs: usize,
    is_cancelled: &(dyn Fn() -> bool + Sync),
    work: impl Fn(&mut S, usize) -> Result<T, RunFailure> + Sync,
) -> Result<Vec<T>, RunFailure> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let worker = || {
        let mut own = S::default();
        let mut done = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                break;
            }
            let outcome = if is_cancelled() {
                Err(RunFailure::Config("run cancelled".to_string()))
            } else {
                catch_unwind(AssertUnwindSafe(|| work(&mut own, index))).unwrap_or_else(|_| {
                    Err(RunFailure::Config(
                        "parallel request worker panicked".to_string(),
                    ))
                })
            };
            if outcome.is_err() {
                stop.store(true, Ordering::Relaxed);
            }
            done.push((index, outcome));
        }
        done
    };
    let mut outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs.min(count)).map(|_| scope.spawn(worker)).collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("worker catches panics"))
            .collect()
    });
    outcomes.sort_unstable_by_key(|(index, _)| *index);
    outcomes.into_iter().map(|(_, outcome)| outcome).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn run_queue_keeps_order_and_refills_free_workers() {
        let doubled = run_queue(50, 4, &|| false, |_: &mut (), index| Ok(index * 2)).unwrap();
        assert_eq!(doubled, (0..50).map(|index| index * 2).collect::<Vec<_>>());
        assert!(
            run_queue(0, 4, &|| false, |_: &mut (), index| Ok(index))
                .unwrap()
                .is_empty()
        );

        // Index 0 can only finish once every other index has run, so one worker must take them all.
        let (sender, receiver) = std::sync::mpsc::channel();
        let (sender, receiver) = (
            std::sync::Mutex::new(sender),
            std::sync::Mutex::new(receiver),
        );
        let order = run_queue(6, 2, &|| false, |_: &mut (), index| {
            if index == 0 {
                let receiver = receiver.lock().unwrap();
                for _ in 1..6 {
                    receiver
                        .recv_timeout(Duration::from_secs(10))
                        .map_err(|_| RunFailure::Config("worker waited for a batch".into()))?;
                }
            } else {
                sender.lock().unwrap().send(()).unwrap();
            }
            Ok(index)
        })
        .unwrap();
        assert_eq!(order, [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn run_queue_stops_on_cancel_error_and_panic() {
        let started = AtomicUsize::new(0);
        let run = |cancel_after: usize, fail: &(dyn Fn(usize) -> Result<(), RunFailure> + Sync)| {
            started.store(0, Ordering::SeqCst);
            let cancelled = || started.load(Ordering::SeqCst) >= cancel_after;
            let outcome = run_queue(1000, 2, &cancelled, |_: &mut (), index| {
                started.fetch_add(1, Ordering::SeqCst);
                fail(index)?;
                std::thread::sleep(Duration::from_millis(1));
                Ok(())
            });
            (
                outcome.unwrap_err().to_string(),
                started.load(Ordering::SeqCst),
            )
        };
        let (error, count) = run(4, &|_| Ok(()));
        assert_eq!(error, "run cancelled");
        assert!(count <= 5, "{count}");

        let (error, count) = run(usize::MAX, &|index| match index {
            0 => {
                std::thread::sleep(Duration::from_millis(20));
                Err(RunFailure::Config("first".into()))
            }
            1 => Err(RunFailure::Config("second".into())),
            _ => Ok(()),
        });
        assert_eq!(error, "first");
        assert!(count < 1000, "{count}");

        let (error, count) = run(usize::MAX, &|index| {
            assert!(index != 3, "expected test panic");
            Ok(())
        });
        assert_eq!(error, "parallel request worker panicked");
        assert!(count < 1000, "{count}");

        // A cancellation that arrives after the last request started does not discard the run.
        let last = AtomicBool::new(false);
        let done = run_queue(
            3,
            1,
            &|| last.load(Ordering::SeqCst),
            |_: &mut (), index| {
                last.store(index == 2, Ordering::SeqCst);
                Ok(index)
            },
        );
        assert_eq!(done.unwrap(), [0, 1, 2]);
    }
}
