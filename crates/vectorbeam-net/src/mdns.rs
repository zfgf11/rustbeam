use std::net::IpAddr;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use vectorbeam::{DeviceInfo, MDNS_SERVICE_TYPE};

use crate::{NetError, Result};

/// An active mDNS advertisement. The service is withdrawn when this value drops.
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl MdnsAdvertiser {
    /// Registers a VectorBeam service advertisement for the given device.
    pub fn register(
        info: &DeviceInfo,
        instance_name: &str,
        host_name: &str,
        ip: IpAddr,
    ) -> Result<Self> {
        let daemon = ServiceDaemon::new().map_err(|error| NetError::Mdns(error.to_string()))?;
        let records = info.to_txt_records();
        let service = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            instance_name,
            host_name,
            ip,
            info.port,
            records.as_slice(),
        )
        .map_err(|error| NetError::Mdns(error.to_string()))?;
        let fullname = service.get_fullname().to_owned();
        daemon
            .register(service)
            .map_err(|error| NetError::Mdns(error.to_string()))?;

        Ok(Self { daemon, fullname })
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Finds VectorBeam services announced on the local network until `timeout` elapses.
pub fn discover_devices(timeout: Duration) -> Result<Vec<(DeviceInfo, IpAddr)>> {
    let daemon = ServiceDaemon::new().map_err(|error| NetError::Mdns(error.to_string()))?;
    let receiver = match daemon.browse(MDNS_SERVICE_TYPE) {
        Ok(receiver) => receiver,
        Err(error) => {
            let _ = daemon.shutdown();
            return Err(NetError::Mdns(error.to_string()));
        }
    };

    let deadline = Instant::now() + timeout;
    let mut devices = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        match receiver.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(service)) => {
                let records = service
                    .get_properties()
                    .iter()
                    .map(|property| (property.key().to_owned(), property.val_str().to_owned()))
                    .collect::<Vec<_>>();
                if let Ok(device) = DeviceInfo::from_txt_records(&records) {
                    devices.extend(
                        service
                            .get_addresses()
                            .iter()
                            .map(|address| (device.clone(), address.to_ip_addr())),
                    );
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    let _ = daemon.shutdown();
    Ok(devices)
}
