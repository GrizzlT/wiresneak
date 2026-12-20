use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl, Watcher};
use std::time::Duration;
use tokio::time::Instant;

const GRACE: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq)]
enum Pool {
    Private { last_ok: Instant },
    Public { retry_at: Instant },
}

impl Pool {
    fn needs_fallback(&mut self, now: Instant, connected: bool, denied: bool) -> bool {
        let Self::Private { last_ok } = self else {
            return false;
        };
        if connected {
            *last_ok = now;
            return false;
        }
        denied || now.duration_since(*last_ok) >= GRACE
    }
}

async fn switch(ep: &Endpoint, from: &RelayMap, to: &RelayMap) {
    // Keep at least one candidate throughout the change. The endpoint and TUN stay up.
    for cfg in to.relays::<Vec<_>>() {
        ep.insert_relay(cfg.url.clone(), cfg).await;
    }
    for url in from.urls::<Vec<_>>() {
        if !to.contains(&url) {
            ep.remove_relay(&url).await;
        }
    }
}

async fn reachable(client: &reqwest::Client, urls: &[RelayUrl]) -> bool {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let mut probes = urls
        .iter()
        .map(|url| async move {
            let Ok(url) = url.join("/ping") else {
                return false;
            };
            client
                .get(url)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
        })
        .collect::<FuturesUnordered<_>>();
    while let Some(ok) = probes.next().await {
        if ok {
            return true;
        }
    }
    false
}

pub fn start(ep: Endpoint, urls: Vec<RelayUrl>) -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()?;
    let public = RelayMode::Default.relay_map();
    // RelayMap clones share mutations, so keep a separate snapshot from the live endpoint.
    let private = RelayMap::empty();
    for url in &urls {
        private.insert(url.clone(), RelayConfig::new(url.clone(), None).into());
    }
    tokio::spawn(async move {
        let mut pool = Pool::Private {
            last_ok: Instant::now(),
        };
        let mut retry = RETRY;
        let mut status = ep.home_relay_status();
        while !ep.is_closed() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = Instant::now();
            let current = status.get();
            let mut preferred = current.iter().filter(|r| private.contains(r.url()));
            let connected = preferred.clone().any(|r| r.is_connected());
            let denied = preferred.any(|r| r.auth_denied_reason().is_some());
            if connected {
                retry = RETRY;
            }
            if pool.needs_fallback(now, connected, denied) {
                println!("relay_pool=public denied={denied}");
                switch(&ep, &private, &public).await;
                pool = Pool::Public {
                    retry_at: now + retry,
                };
                retry = (retry * 2).min(Duration::from_secs(600));
            } else if let Pool::Public { retry_at } = pool
                && now >= retry_at
            {
                if reachable(&client, &urls).await {
                    println!("relay_pool=private retry=true");
                    switch(&ep, &public, &private).await;
                    pool = Pool::Private {
                        last_ok: Instant::now(),
                    };
                } else {
                    pool = Pool::Public {
                        retry_at: now + RETRY,
                    };
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_grace_and_denial() {
        let t = Instant::now();
        let mut pool = Pool::Private { last_ok: t };
        assert!(!pool.needs_fallback(t, false, false));
        assert!(pool.needs_fallback(t + GRACE, false, false));
        assert!(!pool.needs_fallback(t + GRACE, true, false));
        assert!(!pool.needs_fallback(t + GRACE + Duration::from_secs(2), false, false));
        assert!(pool.needs_fallback(t + GRACE * 2, false, false));
        assert!(pool.needs_fallback(t + GRACE * 2, false, true));
        let mut public = Pool::Public { retry_at: t };
        assert!(!public.needs_fallback(t + GRACE, false, true));
    }
}
