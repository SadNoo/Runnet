use std::io;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;

use crate::address::Address;
use crate::outbound::{BoxStream, Outbound};
use crate::udp::BoxUdp;

/// `select` group: forwards to the member currently chosen by the user.
pub struct Selector {
    name: String,
    members: Vec<Arc<dyn Outbound>>,
    selected: RwLock<usize>,
}

impl Selector {
    pub fn new(name: String, members: Vec<Arc<dyn Outbound>>) -> Self {
        assert!(!members.is_empty(), "validated config never has empty groups");
        Self { name, members, selected: RwLock::new(0) }
    }

    pub fn members(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|m| m.name())
    }

    pub fn selected(&self) -> &str {
        self.members[*self.selected.read().unwrap()].name()
    }

    /// Returns false if `member` is not part of this group.
    pub fn select(&self, member: &str) -> bool {
        match self.members.iter().position(|m| m.name() == member) {
            Some(i) => {
                *self.selected.write().unwrap() = i;
                true
            }
            None => false,
        }
    }

    fn current(&self) -> Arc<dyn Outbound> {
        self.members[*self.selected.read().unwrap()].clone()
    }
}

#[async_trait]
impl Outbound for Selector {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Selector"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        self.current().connect_tcp(target).await
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        self.current().connect_udp(target).await
    }

    fn resolve_chain(&self) -> Vec<String> {
        let mut chain = vec![self.name.clone()];
        chain.extend(self.current().resolve_chain());
        chain
    }
}
