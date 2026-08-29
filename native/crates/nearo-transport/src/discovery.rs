use std::{collections::HashMap, net::IpAddr, time::Duration};

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use thiserror::Error;

const SERVICE_TYPE: &str = "_nearo._udp.local.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAdvertisement {
    /// Short-lived identifier rotated by the identity layer to prevent LAN tracking.
    pub discovery_id: String,
    pub display_name: String,
    pub host_name: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub protocol_version: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    Found(PeerAdvertisement),
    Removed { fullname: String },
}

pub struct LanDiscovery {
    daemon: ServiceDaemon,
    registered_fullname: Option<String>,
}

impl LanDiscovery {
    pub fn new() -> Result<Self, DiscoveryError> {
        Ok(Self {
            daemon: ServiceDaemon::new()?,
            registered_fullname: None,
        })
    }

    pub fn advertise(
        &mut self,
        discovery_id: &str,
        display_name: &str,
        host_name: &str,
        address: IpAddr,
        port: u16,
    ) -> Result<(), DiscoveryError> {
        if !(12..=64).contains(&discovery_id.len())
            || !discovery_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(DiscoveryError::InvalidDiscoveryId);
        }
        let properties = [
            ("discovery_id", discovery_id.to_owned()),
            ("name", display_name.to_owned()),
            ("protocol", nearo_protocol::PROTOCOL_VERSION.to_string()),
        ];
        let service = ServiceInfo::new(
            SERVICE_TYPE,
            discovery_id,
            host_name,
            address,
            port,
            &properties[..],
        )?
        .enable_addr_auto();
        self.registered_fullname = Some(service.get_fullname().to_owned());
        self.daemon.register(service)?;
        Ok(())
    }

    /// Withdraws this device's advertisement while keeping browsing alive.
    pub fn stop_advertising(&mut self) -> Result<(), DiscoveryError> {
        if let Some(fullname) = self.registered_fullname.take() {
            self.daemon.unregister(&fullname)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_advertising(&self) -> bool {
        self.registered_fullname.is_some()
    }

    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>, DiscoveryError> {
        Ok(self.daemon.browse(SERVICE_TYPE)?)
    }

    pub fn recv_timeout(
        receiver: &mdns_sd::Receiver<ServiceEvent>,
        timeout: Duration,
    ) -> Result<Option<DiscoveryEvent>, DiscoveryError> {
        let event = match receiver.recv_timeout(timeout) {
            Ok(event) => event,
            Err(mdns_sd::RecvTimeoutError::Timeout) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        match event {
            ServiceEvent::ServiceResolved(info) => {
                Ok(Some(DiscoveryEvent::Found(parse_peer(&info)?)))
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                Ok(Some(DiscoveryEvent::Removed { fullname }))
            }
            _ => Ok(None),
        }
    }

    pub fn shutdown(mut self) -> Result<(), DiscoveryError> {
        if let Some(fullname) = self.registered_fullname.take() {
            self.daemon.unregister(&fullname)?;
        }
        self.daemon.shutdown()?;
        Ok(())
    }
}

fn parse_peer(info: &ResolvedService) -> Result<PeerAdvertisement, DiscoveryError> {
    let properties: HashMap<_, _> = info
        .get_properties()
        .iter()
        .map(|property| (property.key(), property.val_str()))
        .collect();
    let required = |key: &'static str| {
        properties
            .get(key)
            .copied()
            .filter(|value| !value.is_empty())
            .ok_or(DiscoveryError::MissingProperty(key))
    };
    Ok(PeerAdvertisement {
        discovery_id: required("discovery_id")?.to_owned(),
        display_name: required("name")?.to_owned(),
        host_name: info.get_hostname().to_owned(),
        addresses: info
            .get_addresses()
            .iter()
            .map(mdns_sd::ScopedIp::to_ip_addr)
            .collect(),
        port: info.get_port(),
        protocol_version: required("protocol")?.parse()?,
    })
}

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("mDNS error: {0}")]
    Mdns(#[from] mdns_sd::Error),
    #[error("mDNS receive error: {0}")]
    Receive(#[from] mdns_sd::RecvTimeoutError),
    #[error("advertisement is missing property {0}")]
    MissingProperty(&'static str),
    #[error("discovery ID must be 12-64 URL-safe characters")]
    InvalidDiscoveryId,
    #[error("advertisement has an invalid protocol version: {0}")]
    InvalidProtocol(#[from] std::num::ParseIntError),
    #[error("could not start the discovery thread: {0}")]
    Thread(std::io::Error),
}
