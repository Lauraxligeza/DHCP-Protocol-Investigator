use crate::models::{DhcpLease, LeaseEvent, LeaseState};

impl LeaseState {
    pub fn transition(self, event: LeaseEvent) -> Option<Self> {
        match (self, event) {
            (Self::Init, LeaseEvent::Discover) => Some(Self::Selecting),
            (Self::Selecting, LeaseEvent::Offer) => Some(Self::Selecting),
            (Self::Selecting, LeaseEvent::Request) => Some(Self::Requesting),
            (Self::Requesting, LeaseEvent::Ack) => Some(Self::Bound),
            (Self::Requesting, LeaseEvent::Nak) => Some(Self::Invalidated),
            (Self::Bound, LeaseEvent::RenewalRequest) => Some(Self::Renewing),
            (Self::Renewing, LeaseEvent::Ack) => Some(Self::Bound),
            (Self::Renewing, LeaseEvent::Nak) => Some(Self::Invalidated),
            (Self::Renewing, LeaseEvent::RebindingRequest) => Some(Self::Rebinding),
            (Self::Bound, LeaseEvent::RebindingRequest) => Some(Self::Rebinding),
            (Self::Rebinding, LeaseEvent::Ack) => Some(Self::Bound),
            (Self::Rebinding, LeaseEvent::Nak) => Some(Self::Invalidated),
            (Self::Renewing, LeaseEvent::RenewalRequest) => Some(Self::Renewing),
            (Self::Rebinding, LeaseEvent::RebindingRequest) => Some(Self::Rebinding),
            (Self::Bound | Self::Renewing | Self::Rebinding, LeaseEvent::Release) => {
                Some(Self::Released)
            }
            (Self::Bound | Self::Renewing | Self::Rebinding, LeaseEvent::Expiration) => {
                Some(Self::Expired)
            }
            (Self::Bound, LeaseEvent::Decline) => Some(Self::Invalidated),
            (Self::Released | Self::Expired | Self::Invalidated, LeaseEvent::Discover) => {
                Some(Self::Selecting)
            }
            _ => None,
        }
    }
}
impl DhcpLease {
    pub fn expires_at_ms(&self) -> u64 {
        let lease_ms = u64::from(self.lease_time) * 1_000;
        self.acquired_at_ms.saturating_add(lease_ms)
    }

    pub fn renews_at_ms(&self) -> u64 {
        let renewal_ms = u64::from(self.renewal_time) * 1_000;
        self.acquired_at_ms.saturating_add(renewal_ms)
    }

    pub fn rebinds_at_ms(&self) -> u64 {
        let rebinding_ms = u64::from(self.rebinding_time) * 1_000;
        self.acquired_at_ms.saturating_add(rebinding_ms)
    }

    pub fn has_valid_timers(&self) -> bool {
        self.renewal_time > 0
            && self.renewal_time < self.rebinding_time
            && self.rebinding_time < self.lease_time
    }

    pub fn state_at(&self, timestamp_ms: u64) -> LeaseState {
        match self.state {
            LeaseState::Released | LeaseState::Invalidated | LeaseState::Expired => {
                return self.state;
            }
            _ => {}
        }

        if timestamp_ms < self.acquired_at_ms {
            LeaseState::Init
        } else if timestamp_ms >= self.expires_at_ms() {
            LeaseState::Expired
        } else if timestamp_ms >= self.rebinds_at_ms() {
            LeaseState::Rebinding
        } else if timestamp_ms >= self.renews_at_ms() {
            LeaseState::Renewing
        } else {
            LeaseState::Bound
        }
    }
}
