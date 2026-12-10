use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use ipnet::Ipv4Net;

/// Fake-IP pool: hands out addresses from `range` round-robin, evicting the
/// oldest mapping when it wraps around.
pub struct FakePool {
    range: Ipv4Net,
    inner: Mutex<Inner>,
}

struct Inner {
    by_name: HashMap<String, u32>,
    by_ip: HashMap<u32, String>,
    next: u32,
}

impl FakePool {
    pub fn new(range: Ipv4Net) -> Self {
        Self { range, inner: Mutex::new(Inner { by_name: HashMap::new(), by_ip: HashMap::new(), next: 0 }) }
    }

    fn first(&self) -> u32 {
        // Skip the network address and the first host (often used as gateway).
        u32::from(self.range.network()) + 2
    }

    fn last(&self) -> u32 {
        u32::from(self.range.broadcast()) - 1
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.range.contains(&ip)
    }

    pub fn allocate(&self, host: &str) -> Ipv4Addr {
        let mut inner = self.inner.lock().unwrap();
        if let Some(ip) = inner.by_name.get(host) {
            return Ipv4Addr::from(*ip);
        }
        let (first, last) = (self.first(), self.last());
        if inner.next < first || inner.next > last {
            inner.next = first;
        }
        let ip = inner.next;
        inner.next = if ip == last { first } else { ip + 1 };
        if let Some(old) = inner.by_ip.remove(&ip) {
            inner.by_name.remove(&old);
        }
        inner.by_ip.insert(ip, host.to_string());
        inner.by_name.insert(host.to_string(), ip);
        Ipv4Addr::from(ip)
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.lock().unwrap().by_ip.get(&u32::from(ip)).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_and_wrap() {
        // /29: 8 addresses, usable fake range .2 ..= .6 (5 addresses).
        let pool = FakePool::new("198.18.0.0/29".parse().unwrap());
        let a = pool.allocate("a.com");
        assert_eq!(a, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(pool.allocate("a.com"), a, "stable for the same name");
        for i in 0..4 {
            pool.allocate(&format!("n{i}.com"));
        }
        assert_eq!(pool.lookup(Ipv4Addr::new(198, 18, 0, 6)).as_deref(), Some("n3.com"));
        // Wraps and evicts a.com.
        assert_eq!(pool.allocate("b.com"), a);
        assert_eq!(pool.lookup(a).as_deref(), Some("b.com"));
        assert!(pool.allocate("a.com") != a);
        assert!(pool.contains(Ipv4Addr::new(198, 18, 0, 7)));
        assert!(!pool.contains(Ipv4Addr::new(198, 19, 0, 1)));
    }
}
