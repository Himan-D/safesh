use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

pub struct ProxyHandle {
    pub port: u16,
    pub blocked_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

pub fn is_domain_allowed(host: &str, allow_domains: &[String]) -> bool {
    let host_only = host.split(':').next().unwrap_or(host).trim().to_lowercase();
    for pat in allow_domains {
        let p = pat.trim().to_lowercase();
        if p == host_only {
            return true;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if host_only == suffix || host_only.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

pub fn start_allowlist_proxy(allow_domains: Vec<String>) -> Result<ProxyHandle, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Failed to bind proxy: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Proxy addr error: {e}"))?
        .port();
    let stop = Arc::new(AtomicBool::new(false));
    let blocked_count = Arc::new(AtomicUsize::new(0));

    let stop_clone = Arc::clone(&stop);
    let blocked_clone = Arc::clone(&blocked_count);
    let domains = Arc::new(allow_domains);

    thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_clone.load(Ordering::Relaxed) {
                break;
            }
            let Ok(client) = stream else { continue };
            let domains = Arc::clone(&domains);
            let blocked = Arc::clone(&blocked_clone);
            thread::spawn(move || handle_client(client, &domains, &blocked));
        }
    });

    Ok(ProxyHandle {
        port,
        blocked_count,
        stop,
    })
}

fn handle_client(mut client: TcpStream, allow_domains: &[String], blocked: &AtomicUsize) {
    let Ok(cloned) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut first_line = String::new();
    if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
        return;
    }

    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        // Drain headers
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line == "\r\n" || line == "\n" {
                break;
            }
            line.clear();
        }
        if !is_domain_allowed(target, allow_domains) {
            blocked.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 27\r\n\r\n[safesh] domain blocked\r\n",
            );
            return;
        }
        let Ok(upstream) = TcpStream::connect(target) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        tunnel(client, upstream);
    } else {
        // Plain HTTP: extract Host from absolute URL or Host header
        let mut headers = Vec::new();
        let mut host = extract_http_host(target).unwrap_or_default();
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.to_ascii_lowercase().starts_with("host:") && host.is_empty() {
                host = line[5..].trim().to_string();
            }
            let done = line == "\r\n" || line == "\n";
            headers.push(line.clone());
            line.clear();
            if done {
                break;
            }
        }
        if host.is_empty() || !is_domain_allowed(&host, allow_domains) {
            blocked.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 27\r\n\r\n[safesh] domain blocked\r\n",
            );
            return;
        }
        let addr = if host.contains(':') {
            host
        } else {
            format!("{host}:80")
        };
        let Ok(mut upstream) = TcpStream::connect(&addr) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        let _ = upstream.write_all(first_line.as_bytes());
        for h in headers {
            let _ = upstream.write_all(h.as_bytes());
        }
        tunnel(client, upstream);
    }
}

fn extract_http_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let host_port = rest.split('/').next()?;
    Some(host_port.to_string())
}

fn tunnel(a: TcpStream, b: TcpStream) {
    let Ok(mut a_read) = a.try_clone() else {
        return;
    };
    let Ok(mut b_write) = b.try_clone() else {
        return;
    };
    let Ok(mut b_read) = b.try_clone() else {
        return;
    };
    let mut a_write = a;

    let t1 = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n) = a_read.read(&mut buf) {
            if n == 0 || b_write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = b_write.shutdown(Shutdown::Write);
    });
    let mut buf = [0u8; 8192];
    while let Ok(n) = b_read.read(&mut buf) {
        if n == 0 || a_write.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = a_write.shutdown(Shutdown::Write);
    let _ = t1.join();
}

#[cfg(test)]
mod tests {
    use super::is_domain_allowed;

    #[test]
    fn wildcard_does_not_match_suffix_spoof() {
        let allow = vec!["*.github.com".to_string(), "crates.io".to_string()];
        assert!(is_domain_allowed("api.github.com:443", &allow));
        assert!(is_domain_allowed("github.com", &allow));
        assert!(is_domain_allowed("crates.io:443", &allow));
        assert!(!is_domain_allowed("evilgithub.com:443", &allow));
        assert!(!is_domain_allowed("notcrates.io:443", &allow));
    }
}
