use crate::models::{DhcpMessageType, DhcpPacket, LeaseEvent, RequestKind, TransactionKey};

impl DhcpMessageType {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => Self::Unknown(value),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Discover => 1,
            Self::Offer => 2,
            Self::Request => 3,
            Self::Decline => 4,
            Self::Ack => 5,
            Self::Nak => 6,
            Self::Release => 7,
            Self::Inform => 8,
            Self::Unknown(value) => value,
        }
    }
}

impl DhcpPacket {
    pub fn is_request(&self) -> bool {
        self.message_type == DhcpMessageType::Request
    }
    pub fn transaction_key(&self) -> TransactionKey {
        TransactionKey {
            xid: self.xid,
            client_mac: self.client_mac,
        }
    }

    pub fn is_ack(&self) -> bool {
        self.message_type == DhcpMessageType::Ack
    }

    pub fn is_nak(&self) -> bool {
        self.message_type == DhcpMessageType::Nak
    }

    pub fn classify_request(&self) -> Option<RequestKind> {
        if !self.is_request() {
            return None;
        }

        let kind = if self.ciaddr.is_unspecified()
            && self.destination_ip.is_broadcast()
            && self.requested_ip.is_some()
            && self.server_id.is_some()
        {
            RequestKind::Selecting
        } else if self.ciaddr.is_unspecified()
            && self.destination_ip.is_broadcast()
            && self.requested_ip.is_some()
            && self.server_id.is_none()
        {
            RequestKind::InitReboot
        } else if !self.ciaddr.is_unspecified()
            && !self.destination_ip.is_unspecified()
            && !self.destination_ip.is_broadcast()
            && !self.destination_ip.is_multicast()
            && self.requested_ip.is_none()
            && self.server_id.is_none()
        {
            RequestKind::Renewing
        } else if !self.ciaddr.is_unspecified()
            && self.destination_ip.is_broadcast()
            && self.requested_ip.is_none()
            && self.server_id.is_none()
        {
            RequestKind::Rebinding
        } else {
            RequestKind::Unknown
        };

        Some(kind)
    }

    pub fn to_lease_event(&self) -> Option<LeaseEvent> {
        match self.message_type {
            DhcpMessageType::Discover => Some(LeaseEvent::Discover),
            DhcpMessageType::Offer => Some(LeaseEvent::Offer),
            DhcpMessageType::Request => match self.classify_request() {
                Some(RequestKind::Selecting) | Some(RequestKind::InitReboot) => {
                    Some(LeaseEvent::Request)
                }
                Some(RequestKind::Renewing) => Some(LeaseEvent::RenewalRequest),
                Some(RequestKind::Rebinding) => Some(LeaseEvent::RebindingRequest),
                Some(RequestKind::Unknown) | None => None,
            },
            DhcpMessageType::Ack => Some(LeaseEvent::Ack),
            DhcpMessageType::Nak => Some(LeaseEvent::Nak),
            DhcpMessageType::Release => Some(LeaseEvent::Release),
            DhcpMessageType::Decline => Some(LeaseEvent::Decline),
            DhcpMessageType::Inform | DhcpMessageType::Unknown(_) => None,
        }
    }
}
