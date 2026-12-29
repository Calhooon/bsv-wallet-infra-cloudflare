//! The two rate limits (`StorageServer.ts:477-487, 540-549`;
//! `RateLimitPolicy.ts:10-37`): 300 a minute per IP before auth, skipping
//! GET, HEAD and OPTIONS, and 1,000 a minute per identity after it, both
//! answered `429 ERR_RATE_LIMITED`.
//!
//! The counters are the Workers rate-limit bindings `RATE_LIMIT_IP` and
//! `RATE_LIMIT_IDENTITY` (`wrangler.toml`; the numbers live there, as
//! `simple = { limit, period }`). A binding counts per Cloudflare location
//! and needs no D1 statement and no account id. A Worker without the binding
//! is not limited (the operator's choice; `GET /` names each binding `bound`
//! or `absent`); a limiter that faults admits the request and logs, so an
//! outage of the counter is never an outage of the door.
//!
//! Two more count, by the caller's address alone, the calls whose scripts are
//! large, or are not ordinary ([`call_binding`], [`HeavyCount`]):
//! `RATE_LIMIT_MEDIUM` and `RATE_LIMIT_LARGE`.

use std::net::{IpAddr, Ipv6Addr};

use super::scripts::Scripts;
use super::Refusal;

/// The binding counting requests per IP before auth (300 a minute).
pub const IP_BINDING: &str = "RATE_LIMIT_IP";

/// The binding counting requests per identity after auth (1,000 a minute).
pub const IDENTITY_BINDING: &str = "RATE_LIMIT_IDENTITY";

/// The binding counting the calls of the medium class per address (30 a minute).
pub const MEDIUM_BINDING: &str = "RATE_LIMIT_MEDIUM";

/// The binding counting the calls of the large class per address (1 a minute).
pub const LARGE_BINDING: &str = "RATE_LIMIT_LARGE";

/// The most bytes of scripts a call may have this server run and never be
/// counted, when they are ordinary (`super::scripts`): 16,384.
pub const UNCOUNTED_MAX_BYTES: u64 = 16_384;

/// The most bytes of the medium class, 102,400; more is the large class.
pub const MEDIUM_MAX_BYTES: u64 = 102_400;

/// The binding that counts a call by the `bytes` it weighs; `None`: its bytes
/// do not count it.
pub fn heavy_binding(bytes: u64) -> Option<&'static str> {
    if bytes <= UNCOUNTED_MAX_BYTES {
        None
    } else if bytes <= MEDIUM_MAX_BYTES {
        Some(MEDIUM_BINDING)
    } else {
        Some(LARGE_BINDING)
    }
}

/// The binding that counts a call: the one its `bytes` name, or, where they
/// name none, the medium one for a call whose scripts are not `ordinary`
/// (`super::scripts`). `ordinary` is asked only of a call its bytes do not
/// count. `None`: not counted.
pub fn call_binding(bytes: u64, ordinary: impl FnOnce() -> bool) -> Option<&'static str> {
    heavy_binding(bytes).or_else(|| (!ordinary()).then_some(MEDIUM_BINDING))
}

/// The count of one call, asked at most once: by its bytes, or else by its
/// scripts, read a bundle at a time, each before it is run.
pub struct CallCount {
    bytes: u64,
    scripts: Scripts,
    asked: bool,
}

impl CallCount {
    /// A call of at most `bytes` of scripts, none of them read.
    pub fn of(bytes: u64) -> Self {
        Self {
            bytes,
            scripts: Scripts::new(),
            asked: false,
        }
    }

    /// Weigh a call that was not asked by `bytes` more; none are added once it
    /// was.
    pub fn weigh(&mut self, bytes: u64) {
        if !self.asked {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }

    /// Read more of the call's scripts; nothing is read once it was asked.
    pub fn read(&mut self, into: impl FnOnce(&mut Scripts)) {
        if !self.asked {
            into(&mut self.scripts);
        }
    }

    /// The binding to ask now ([`call_binding`]): `None` once it was asked,
    /// and while the call is not counted for what was read of it.
    pub fn due(&mut self) -> Option<&'static str> {
        if self.asked {
            return None;
        }
        let binding = call_binding(self.bytes, || self.scripts.ordinary());
        self.asked = binding.is_some();
        binding
    }
}

/// The description of the answer over either count: a wait, never a verdict.
pub const WAIT_TEXT: &str = "Not judged yet: wait 60 seconds and present the same payment again. This is no verdict on the payment; do not pay again.";

/// The 429 over either count.
pub fn wait() -> Refusal {
    Refusal::plain(429, "ERR_RATE_LIMITED", WAIT_TEXT)
}

/// One request's count of the scripts it can have this server run, by the
/// caller's address ([`ip_key`]).
pub struct HeavyCount<'a> {
    env: &'a worker::Env,
    ip_key: &'a str,
    waiting: std::sync::OnceLock<&'static str>,
}

impl<'a> HeavyCount<'a> {
    pub fn new(env: &'a worker::Env, ip_key: &'a str) -> Self {
        Self {
            env,
            ip_key,
            waiting: std::sync::OnceLock::new(),
        }
    }

    /// Count a call on `binding`, its class ([`call_binding`]). Over the
    /// count the call ends here, and [`waiting`](Self::waiting) names the
    /// binding.
    pub async fn admit(&self, binding: &'static str) -> crate::error::Result<()> {
        if admit(self.env, binding, self.ip_key.to_string()).await {
            return Ok(());
        }
        let _ = self.waiting.set(binding);
        Err(crate::error::Error::Refused {
            message: WAIT_TEXT.to_string(),
            data: serde_json::json!({ "code": "ERR_RATE_LIMITED" }),
        })
    }

    /// The binding whose count this request met, when it was not admitted:
    /// the request is answered [`wait`].
    pub fn waiting(&self) -> Option<&'static str> {
        self.waiting.get().copied()
    }
}

/// The pre-auth limit skips the reads (`StorageServer.ts:482`).
pub fn pre_auth_skips(method: &worker::Method) -> bool {
    matches!(
        method,
        worker::Method::Get | worker::Method::Head | worker::Method::Options
    )
}

/// The pre-auth key: `ip:` and the caller's address (`CF-Connecting-IP`),
/// an IPv6 address by its /56 as `express-rate-limit`'s `ipKeyGenerator` does.
pub fn ip_key(connecting_ip: Option<&str>) -> String {
    let Some(raw) = connecting_ip.map(str::trim).filter(|s| !s.is_empty()) else {
        return "ip:unknown".to_string();
    };
    match raw.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let mut octets = v6.octets();
            octets[7..].fill(0);
            format!("ip:{}/56", Ipv6Addr::from(octets))
        }
        Ok(IpAddr::V4(v4)) => format!("ip:{v4}"),
        Err(_) => format!("ip:{raw}"),
    }
}

/// The post-auth key: `identity:` and the session's identity key, or the IP
/// key when there is none (`RateLimitPolicy.ts:29-37`).
pub fn identity_key(identity: &str, connecting_ip: Option<&str>) -> String {
    let identity = identity.trim();
    if identity.is_empty() || identity == "unknown" {
        return ip_key(connecting_ip);
    }
    format!("identity:{identity}")
}

/// The reference's 429 (`RateLimitPolicy.ts:18-24`).
pub fn limited() -> Refusal {
    Refusal::plain(
        429,
        "ERR_RATE_LIMITED",
        "Too many requests. Please retry later.",
    )
}

/// The limit and window of a binding (the reference's for the first two,
/// `StorageServer.ts:480, 542`), for the draft-8 headers; the binding counts by `wrangler.toml`'s
/// `simple` and reports neither number.
pub fn reference_limit(binding: &str) -> (u32, u32) {
    match binding {
        IP_BINDING => (300, 60),
        MEDIUM_BINDING => (30, 60),
        LARGE_BINDING => (1, 60),
        _ => (1_000, 60),
    }
}

/// The policy's name as `express-rate-limit` forms it: the limit, `-in-`,
/// and the window in its largest whole unit (`300-in-1min`).
fn policy_name(limit: u32, window_secs: u32) -> String {
    let duration = match window_secs {
        s if s < 60 => format!("{s}sec"),
        s if s < 3_600 => format!("{}min", s / 60),
        s if s < 86_400 => {
            let h = s / 3_600;
            format!("{h}hr{}", if h > 1 { "s" } else { "" })
        }
        s => {
            let d = s / 86_400;
            format!("{d}day{}", if d > 1 { "s" } else { "" })
        }
    };
    format!("{limit}-in-{duration}")
}

/// The headers of a 429 on `binding` for the counted `key`, the draft-8 set
/// the reference enables (`RateLimitPolicy.ts:16`, `standardHeaders:
/// 'draft-8'`): `RateLimit`, `RateLimit-Policy` and `Retry-After`. The
/// remaining count of a refused request is 0. The binding gives no reset
/// time, so `t` and `Retry-After` are the whole window, as
/// `express-rate-limit` sends when it has none. The partition key is its
/// `pk`: the base64 of the leading 12 hex digits of the key's SHA-256, the
/// key being the bare address where the address is counted (the reference's
/// default key).
pub fn limited_headers(binding: &str, key: &str) -> Vec<(String, String)> {
    let (limit, window) = reference_limit(binding);
    let name = policy_name(limit, window);
    let partition = if binding == IDENTITY_BINDING {
        key
    } else {
        key.strip_prefix("ip:").unwrap_or(key)
    };
    let digest = hex::encode(bsv_sdk::primitives::sha256(partition.as_bytes()));
    let pk = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        digest.get(..12).unwrap_or(&digest),
    );
    vec![
        (
            "RateLimit".to_string(),
            format!("\"{name}\"; r=0; t={window}"),
        ),
        (
            "RateLimit-Policy".to_string(),
            format!("\"{name}\"; q={limit}; w={window}; pk=:{pk}:"),
        ),
        ("Retry-After".to_string(), window.to_string()),
    ]
}

/// Whether `binding` is bound on this Worker: `"bound"` or `"absent"`.
pub fn binding_state(env: &worker::Env, binding: &str) -> &'static str {
    if env.rate_limiter(binding).is_ok() {
        "bound"
    } else {
        "absent"
    }
}

/// What the two counts of scripts count, as `GET /` says it to a caller.
pub const COUNTED_TEXT: &str = "A call of at most 16384 bytes whose scripts are ordinary operations, at most 1024 of them, is never counted. Any other is counted by the caller's address: 30 a minute up to 102400 bytes, 1 a minute above. Over a count the answer is 429 ERR_RATE_LIMITED: wait 60 seconds and present the same call again.";

/// The four limits as `GET /` reports them, each `bound` or `absent`, so a
/// Worker deployed without a binding (and so not limited) shows it.
pub fn surface(env: &worker::Env) -> serde_json::Value {
    serde_json::json!({
        IP_BINDING: binding_state(env, IP_BINDING),
        IDENTITY_BINDING: binding_state(env, IDENTITY_BINDING),
        MEDIUM_BINDING: binding_state(env, MEDIUM_BINDING),
        LARGE_BINDING: binding_state(env, LARGE_BINDING),
    })
}

/// Count one request under `key` on `binding`: `false` when the limit is
/// reached. No binding, or a fault of the limiter, admits.
pub async fn admit(env: &worker::Env, binding: &str, key: String) -> bool {
    let Ok(limiter) = env.rate_limiter(binding) else {
        return true;
    };
    match limiter.limit(key).await {
        Ok(outcome) => outcome.success,
        Err(e) => {
            worker::console_error!("rate limit {binding}: {e}; admitted");
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys() {
        assert_eq!(ip_key(Some("203.0.113.7")), "ip:203.0.113.7");
        assert_eq!(
            ip_key(Some("2001:db8:1234:5678:9abc::1")),
            "ip:2001:db8:1234:5600::/56"
        );
        assert_eq!(ip_key(None), "ip:unknown");
        assert_eq!(ip_key(Some("  ")), "ip:unknown");
        assert_eq!(identity_key("02ab", Some("203.0.113.7")), "identity:02ab");
        assert_eq!(
            identity_key("unknown", Some("203.0.113.7")),
            "ip:203.0.113.7"
        );
        assert_eq!(identity_key("", None), "ip:unknown");
    }

    #[test]
    fn reads_skip_the_pre_auth_limit() {
        assert!(pre_auth_skips(&worker::Method::Get));
        assert!(pre_auth_skips(&worker::Method::Head));
        assert!(pre_auth_skips(&worker::Method::Options));
        assert!(!pre_auth_skips(&worker::Method::Post));
    }

    #[test]
    fn the_draft_8_headers() {
        let ip = limited_headers(IP_BINDING, "ip:203.0.113.7");
        assert_eq!(
            ip[0],
            ("RateLimit".into(), "\"300-in-1min\"; r=0; t=60".into())
        );
        // The pk of "203.0.113.7" by express-rate-limit's getPartitionKey, in Node:
        // Buffer.from(sha256hex.slice(0, 12)).toString("base64").
        let pk = "ZmVjNTI1NjVhYTBj";
        assert_eq!(
            ip[1],
            (
                "RateLimit-Policy".into(),
                format!("\"300-in-1min\"; q=300; w=60; pk=:{pk}:")
            )
        );
        assert_eq!(ip[2], ("Retry-After".into(), "60".into()));
        let identity = limited_headers(IDENTITY_BINDING, "identity:02ab");
        assert_eq!(identity[0].1, "\"1000-in-1min\"; r=0; t=60");
        assert!(identity[1]
            .1
            .starts_with("\"1000-in-1min\"; q=1000; w=60; pk=:"));
        assert_eq!(policy_name(30, 30), "30-in-30sec");
        assert_eq!(policy_name(5, 7_200), "5-in-2hrs");
        assert_eq!(policy_name(5, 86_400), "5-in-1day");
    }

    #[test]
    fn a_call_is_counted_by_its_bytes_in_one_of_two_classes() {
        assert_eq!(heavy_binding(0), None);
        assert_eq!(heavy_binding(16_384), None);
        assert_eq!(heavy_binding(16_385), Some(MEDIUM_BINDING));
        assert_eq!(heavy_binding(102_400), Some(MEDIUM_BINDING));
        assert_eq!(heavy_binding(102_401), Some(LARGE_BINDING));
        assert_eq!(heavy_binding(u64::MAX), Some(LARGE_BINDING));
    }

    #[test]
    fn a_call_is_asked_once_where_its_scripts_are_first_not_ordinary() {
        let nops = |n: usize| move |scripts: &mut Scripts| scripts.input(&[], &vec![0x61; n]);
        let mut small = CallCount::of(UNCOUNTED_MAX_BYTES);
        assert_eq!(small.due(), None);
        small.read(nops(600));
        assert_eq!(small.due(), None);
        small.read(nops(424));
        assert_eq!(small.due(), None);
        small.read(nops(1));
        assert_eq!(small.due(), Some(MEDIUM_BINDING));
        small.read(|_| panic!("read after it was asked"));
        assert_eq!(small.due(), None);
        // One its bytes count is asked by them, and its scripts are not read.
        let mut large = CallCount::of(MEDIUM_MAX_BYTES + 1);
        assert_eq!(large.due(), Some(LARGE_BINDING));
        large.read(|_| panic!("read after it was asked"));
        assert_eq!(large.due(), None);
    }

    #[test]
    fn a_call_weighed_in_parts_is_asked_once_by_all_of_them() {
        // Nothing weighed and nothing read, as of a result `true`: not asked.
        assert_eq!(CallCount::of(0).due(), None);
        let mut count = CallCount::of(0);
        count.weigh(UNCOUNTED_MAX_BYTES);
        assert_eq!(count.due(), None);
        count.weigh(1);
        assert_eq!(count.due(), Some(MEDIUM_BINDING));
        // Asked: more adds nothing.
        count.weigh(u64::MAX);
        assert_eq!(count.due(), None);
        let mut large = CallCount::of(0);
        large.weigh(MEDIUM_MAX_BYTES);
        large.weigh(1);
        assert_eq!(large.due(), Some(LARGE_BINDING));
    }

    #[test]
    fn the_text_of_the_counts_names_the_figures_in_force() {
        let figures = [
            UNCOUNTED_MAX_BYTES,
            super::super::scripts::UNCOUNTED_MAX_STEPS,
            MEDIUM_MAX_BYTES,
        ];
        for figure in figures {
            assert!(COUNTED_TEXT.contains(&figure.to_string()), "{figure}");
        }
    }

    #[test]
    fn a_small_call_is_counted_when_its_scripts_are_not_ordinary() {
        assert_eq!(call_binding(16_384, || true), None);
        assert_eq!(call_binding(0, || false), Some(MEDIUM_BINDING));
        assert_eq!(call_binding(16_384, || false), Some(MEDIUM_BINDING));
        // Counted by its bytes: its scripts are not read.
        let unread = || -> bool { panic!("read") };
        assert_eq!(call_binding(16_385, unread), Some(MEDIUM_BINDING));
        assert_eq!(call_binding(102_401, unread), Some(LARGE_BINDING));
    }

    #[test]
    fn the_wait_is_a_429_with_its_class_headers_and_no_verdict() {
        let r = wait();
        assert_eq!(r.status, 429);
        assert_eq!(r.body["code"], "ERR_RATE_LIMITED");
        assert_eq!(r.body["description"], "Not judged yet: wait 60 seconds and present the same payment again. This is no verdict on the payment; do not pay again.");
        for (binding, name) in [(MEDIUM_BINDING, "30-in-1min"), (LARGE_BINDING, "1-in-1min")] {
            let headers = limited_headers(binding, "ip:203.0.113.7");
            assert_eq!(headers[0].1, format!("\"{name}\"; r=0; t=60"));
            assert!(headers[1].1.ends_with("; w=60; pk=:ZmVjNTI1NjVhYTBj:"));
            assert_eq!(headers[2], ("Retry-After".into(), "60".into()));
        }
    }

    #[test]
    fn the_refusal_is_the_references() {
        let r = limited();
        assert_eq!(r.status, 429);
        assert_eq!(r.body["code"], "ERR_RATE_LIMITED");
        assert_eq!(
            r.body["description"],
            "Too many requests. Please retry later."
        );
    }
}
