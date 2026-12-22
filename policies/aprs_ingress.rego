package dtn.aprs.ingress

import rego.v1

# Fail-closed default: reject any APRS frame that does not match an explicit admission rule.
default decision := {
	"status": "rejected",
	"reason": "denied by default",
}

local_inbox_match if {
	input.packet.kind == "message"
	input.local_target_eid != null
	input.local_target_eid != ""
	some call in input.local_callsigns
	call == input.addressee
}

is_sensor_packet if {
	input.packet.kind == "weather"
}

is_sensor_packet if {
	input.packet.kind == "telemetry"
}

# Rule 1: Messages addressed to a configured local callsign route to local_target_eid.
decision := {
	"status": "accepted",
	"kind": "chat",
	"source_eid": sprintf("dtn://%s/chat", [input.source_dtn_node]),
	"target_eid": input.local_target_eid,
	"send_ack": input.msgno != null,
	"lifetime_secs": 3600,
	"hop_limit": 8,
	"routing": {"mode": "default"},
} if {
	local_inbox_match
}

# Rule 2: Messages whose final unrepeated digipeater alias is "DTN" bridge into DTN /chat.
decision := {
	"status": "accepted",
	"kind": "chat",
	"source_eid": sprintf("dtn://%s/chat", [input.source_dtn_node]),
	"target_eid": sprintf("dtn://%s/chat", [input.addressee_dtn_node]),
	"send_ack": input.msgno != null,
	"lifetime_secs": 3600,
	"hop_limit": 8,
	"routing": {"mode": "default"},
} if {
	input.packet.kind == "message"
	not local_inbox_match
	input.final_unrepeated_alias == "DTN"
	input.addressee_dtn_node != null
	input.addressee_dtn_node != ""
}

# Rule 3: Opt-in APRS weather & telemetry frames translate into RFC 8428 SenML JSON when senml_target_eid is configured.
decision := {
	"status": "accepted",
	"kind": "senml",
	"source_eid": sprintf("dtn://%s/senml", [input.source_dtn_node]),
	"target_eid": input.station.senml_target_eid,
	"send_ack": false,
	"lifetime_secs": 3600,
	"hop_limit": 8,
	"routing": {"mode": "default"},
} if {
	is_sensor_packet
	input.station.senml_target_eid != null
	input.station.senml_target_eid != ""
}
