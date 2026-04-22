use std::{collections::HashSet, net::IpAddr, process::Command, sync::Arc};

use tokio::sync::Mutex;
use tproxy_config::IpCidr;

#[derive(Clone, Default)]
pub struct DynamicBypassController {
    inner: Option<Arc<Mutex<DynamicBypassState>>>,
}

struct DynamicBypassState {
    installer: PlatformInstaller,
    installed: HashSet<IpAddr>,
}

impl DynamicBypassController {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new(enabled: bool) -> Self {
        if !enabled {
            return Self::disabled();
        }

        let Some(installer) = PlatformInstaller::capture() else {
            return Self::disabled();
        };

        Self {
            inner: Some(Arc::new(Mutex::new(DynamicBypassState {
                installer,
                installed: HashSet::new(),
            }))),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub async fn add_ip(&self, ip: IpAddr) {
        let Some(inner) = &self.inner else {
            return;
        };

        let mut state = inner.lock().await;
        if !state.installer.supports(ip) || !state.installed.insert(ip) {
            return;
        }

        if let Err(err) = state.installer.add(ip).await {
            log::warn!("Failed to add dynamic bypass route for {ip}: {err}");
            state.installed.remove(&ip);
        } else {
            log::info!("Added dynamic bypass route for {ip}");
        }
    }

    pub async fn add_ips(&self, ips: &[IpAddr]) {
        for ip in ips {
            self.add_ip(*ip).await;
        }
    }

    pub async fn cleanup(&self) {
        let Some(inner) = &self.inner else {
            return;
        };

        let mut state = inner.lock().await;
        let installed: Vec<_> = state.installed.drain().collect();
        for ip in installed {
            if let Err(err) = state.installer.remove(ip).await {
                log::warn!("Failed to remove dynamic bypass route for {ip}: {err}");
            }
        }
    }
}

#[derive(Clone)]
struct PlatformInstaller {
    #[cfg(target_os = "linux")]
    v4: Option<LinuxRoute>,
    #[cfg(target_os = "linux")]
    v6: Option<LinuxRoute>,
    #[cfg(target_os = "macos")]
    v4_gateway: Option<IpAddr>,
    #[cfg(target_os = "macos")]
    v6_gateway: Option<IpAddr>,
    #[cfg(target_os = "windows")]
    v4_gateway: Option<IpAddr>,
    #[cfg(target_os = "windows")]
    v6_gateway: Option<IpAddr>,
}

impl PlatformInstaller {
    fn capture() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let v4 = LinuxRoute::capture(false);
            let v6 = LinuxRoute::capture(true);
            if v4.is_none() && v6.is_none() {
                return None;
            }
            return Some(Self { v4, v6 });
        }

        #[cfg(target_os = "macos")]
        {
            let v4_gateway = capture_macos_gateway(false);
            let v6_gateway = capture_macos_gateway(true);
            if v4_gateway.is_none() && v6_gateway.is_none() {
                return None;
            }
            return Some(Self { v4_gateway, v6_gateway });
        }

        #[cfg(target_os = "windows")]
        {
            let v4_gateway = capture_windows_gateway(false);
            let v6_gateway = capture_windows_gateway(true);
            if v4_gateway.is_none() && v6_gateway.is_none() {
                return None;
            }
            return Some(Self { v4_gateway, v6_gateway });
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }

    fn supports(&self, ip: IpAddr) -> bool {
        #[cfg(target_os = "linux")]
        {
            return if ip.is_ipv4() { self.v4.is_some() } else { self.v6.is_some() };
        }

        #[cfg(target_os = "macos")]
        {
            return if ip.is_ipv4() {
                self.v4_gateway.is_some()
            } else {
                self.v6_gateway.is_some()
            };
        }

        #[cfg(target_os = "windows")]
        {
            return if ip.is_ipv4() {
                self.v4_gateway.is_some()
            } else {
                self.v6_gateway.is_some()
            };
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = ip;
            false
        }
    }

    async fn add(&self, ip: IpAddr) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let route = if ip.is_ipv4() { self.v4.as_ref() } else { self.v6.as_ref() };
            let Some(route) = route else {
                return Ok(());
            };
            return route.add(ip).await;
        }

        #[cfg(target_os = "macos")]
        {
            let gateway = if ip.is_ipv4() { self.v4_gateway } else { self.v6_gateway };
            let Some(gateway) = gateway else {
                return Ok(());
            };
            return spawn_blocking_command(move || macos_route_cmd("add", ip, gateway)).await;
        }

        #[cfg(target_os = "windows")]
        {
            let gateway = if ip.is_ipv4() { self.v4_gateway } else { self.v6_gateway };
            let Some(gateway) = gateway else {
                return Ok(());
            };
            return spawn_blocking_command(move || windows_route_cmd("add", ip, gateway)).await;
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = ip;
            Ok(())
        }
    }

    async fn remove(&self, ip: IpAddr) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let route = if ip.is_ipv4() { self.v4.as_ref() } else { self.v6.as_ref() };
            let Some(route) = route else {
                return Ok(());
            };
            return route.remove(ip).await;
        }

        #[cfg(target_os = "macos")]
        {
            let gateway = if ip.is_ipv4() { self.v4_gateway } else { self.v6_gateway };
            let Some(gateway) = gateway else {
                return Ok(());
            };
            return spawn_blocking_command(move || macos_route_cmd("delete", ip, gateway)).await;
        }

        #[cfg(target_os = "windows")]
        {
            let gateway = if ip.is_ipv4() { self.v4_gateway } else { self.v6_gateway };
            let Some(gateway) = gateway else {
                return Ok(());
            };
            return spawn_blocking_command(move || windows_route_cmd("delete", ip, gateway)).await;
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = ip;
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct LinuxRoute {
    gateway: Option<String>,
    dev: Option<String>,
    ipv6: bool,
}

#[cfg(target_os = "linux")]
impl LinuxRoute {
    fn capture(ipv6: bool) -> Option<Self> {
        let mut cmd = Command::new("ip");
        if ipv6 {
            cmd.arg("-6");
        }
        let output = cmd.arg("route").arg("show").arg("default").output().ok()?;
        if !output.status.success() {
            return None;
        }

        let line = String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| line.starts_with("default"))?
            .to_string();

        let mut gateway = None;
        let mut dev = None;
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            match part {
                "via" => gateway = parts.next().map(ToOwned::to_owned),
                "dev" => dev = parts.next().map(ToOwned::to_owned),
                _ => {}
            }
        }

        if gateway.is_none() && dev.is_none() {
            return None;
        }

        Some(Self { gateway, dev, ipv6 })
    }

    async fn add(&self, ip: IpAddr) -> std::io::Result<()> {
        let route = host_cidr(ip).to_string();
        let gateway = self.gateway.clone();
        let dev = self.dev.clone();
        let ipv6 = self.ipv6;
        spawn_blocking_command(move || linux_route_cmd("add", ipv6, &route, gateway.as_deref(), dev.as_deref())).await
    }

    async fn remove(&self, ip: IpAddr) -> std::io::Result<()> {
        let route = host_cidr(ip).to_string();
        let gateway = self.gateway.clone();
        let dev = self.dev.clone();
        let ipv6 = self.ipv6;
        spawn_blocking_command(move || linux_route_cmd("delete", ipv6, &route, gateway.as_deref(), dev.as_deref())).await
    }
}

fn host_cidr(ip: IpAddr) -> IpCidr {
    IpCidr::new_host(ip)
}

#[cfg(target_os = "linux")]
fn linux_route_cmd(action: &str, route: bool, cidr: &str, gateway: Option<&str>, dev: Option<&str>) -> std::io::Result<()> {
    let mut cmd = Command::new("ip");
    if route {
        cmd.arg("-6");
    }
    cmd.arg("route").arg(action).arg(cidr);
    if let Some(gateway) = gateway {
        cmd.arg("via").arg(gateway);
    }
    if let Some(dev) = dev {
        cmd.arg("dev").arg(dev);
    }
    run_command(cmd)
}

#[cfg(target_os = "macos")]
fn capture_macos_gateway(ipv6: bool) -> Option<IpAddr> {
    let mut cmd = Command::new("route");
    cmd.arg("-n").arg("get");
    if ipv6 {
        cmd.arg("-inet6");
    }
    cmd.arg("default");
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }

    String::from_utf8_lossy(&output.stdout).lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("gateway:")?.trim().parse().ok()
    })
}

#[cfg(target_os = "macos")]
fn macos_route_cmd(action: &str, ip: IpAddr, gateway: IpAddr) -> std::io::Result<()> {
    let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
    let cidr = host_cidr(ip).to_string();
    let mut cmd = Command::new("route");
    cmd.arg("-n").arg(action).arg(family).arg(cidr).arg(gateway.to_string());
    run_command(cmd)
}

#[cfg(target_os = "windows")]
fn capture_windows_gateway(ipv6: bool) -> Option<IpAddr> {
    let destination = if ipv6 { "::/0" } else { "0.0.0.0/0" };
    let family = if ipv6 { "IPv6" } else { "IPv4" };
    let script = format!(
        "Get-NetRoute -AddressFamily {family} -DestinationPrefix '{destination}' | \
         Sort-Object -Property RouteMetric,InterfaceMetric | \
         Select-Object -First 1 -ExpandProperty NextHop"
    );
    let output = Command::new("powershell").arg("-Command").arg(script).output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_powershell_ip_output(&String::from_utf8_lossy(&output.stdout), ipv6)
}

#[cfg(target_os = "windows")]
fn windows_route_cmd(action: &str, ip: IpAddr, gateway: IpAddr) -> std::io::Result<()> {
    let cidr = host_cidr(ip).to_string();
    let script = windows_route_script(action, &cidr, gateway);
    let mut cmd = Command::new("powershell");
    cmd.arg("-Command").arg(script);
    run_command(cmd)
}

#[cfg(target_os = "windows")]
fn windows_route_script(action: &str, cidr: &str, gateway: IpAddr) -> String {
    match action {
        "add" => {
            format!("New-NetRoute -DestinationPrefix '{cidr}' -NextHop '{gateway}' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null")
        }
        "delete" => format!(
            "Remove-NetRoute -DestinationPrefix '{cidr}' -NextHop '{gateway}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue | Out-Null"
        ),
        _ => unreachable!("unsupported windows route action"),
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_powershell_ip_output(stdout: &str, expect_ipv6: bool) -> Option<IpAddr> {
    stdout.lines().find_map(|line| {
        let ip: IpAddr = line.trim().parse().ok()?;
        let matches_family = if expect_ipv6 { ip.is_ipv6() } else { ip.is_ipv4() };
        if matches_family && !ip.is_unspecified() { Some(ip) } else { None }
    })
}

fn run_command(mut cmd: Command) -> std::io::Result<()> {
    let output = cmd.output()?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(if output.stderr.is_empty() { &output.stdout } else { &output.stderr });
    Err(std::io::Error::other(stderr.trim().to_string()))
}

async fn spawn_blocking_command<F>(f: F) -> std::io::Result<()>
where
    F: FnOnce() -> std::io::Result<()> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| std::io::Error::other(err.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::parse_powershell_ip_output;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_windows_gateway_output_for_ipv4() {
        let output = "\n10.0.0.1\n";
        assert_eq!(
            parse_powershell_ip_output(output, false),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn skips_unspecified_gateway_output() {
        let output = "\n0.0.0.0\n10.0.0.1\n";
        assert_eq!(
            parse_powershell_ip_output(output, false),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn parses_windows_gateway_output_for_ipv6() {
        let output = "\n::\nfe80::1\n";
        assert_eq!(
            parse_powershell_ip_output(output, true),
            Some(IpAddr::V6(Ipv6Addr::from([0xfe80, 0, 0, 0, 0, 0, 0, 1,])))
        );
    }
}
