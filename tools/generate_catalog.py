"""Apply curated overrides and canonicalize both root catalogs."""

import json
import sys
from pathlib import Path

from _json_io import CONSTANTS_PATH, OPCODES_PATH, write_json

EXPECTED_TOP_DESC = "FFXIV 1.23b opcode catalog joined with pcap observations and retail-client analysis. WorldMapBackend holds world<->map backbone packets; both backend directions share opcode integers. WorldMapBackend entries are server-to-server and never cross the client TCP socket, so client-capture pcap evidence is structurally impossible for those wire values. The catalog includes 4 client-side receiver opcodes (0x018E SetRetainerStar, 0x01A2 JobQuestCompleteTriple, 0x01A6 HamletSupplyRanking, 0x01A8 HamletDefenseScore); evidence is xivl-client-structs client receiver decomp."
REVERIFY_METHOD = "live-validation: verify that the retail 1.23b client accepts the behavior in a live session"
CLIENT_SEMANTICS_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "client_opcode_semantics.json"
)
ZONE_DISPATCH_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "zone_dispatch_map.json"
)
DECOMP_OPCODES_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "decomp_opcodes.json"
)
BATTLE_RESULT_SEMANTICS_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "battle_result_semantics.json"
)
ACHIEVEMENT_LIFECYCLE_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "achievement_lifecycle.json"
)
ZONE_DUMMY_CLUSTER_EVIDENCE = (
    "xivl-client-structs:manifests/zone_dummy_callback_cluster.json"
)
MAP_SOCIAL_NEIGHBORHOOD = {
    "0x01c9": {
        "names": ("AddRemoveSocialPacket", "_0x01C9Handler"),
        "name": "_0x01C9Handler",
        "function": "FUN_004C9DA0",
        "confidence": "decomp_routed",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004C9DA0 builds a 0x30-byte "
            "inner record for opcode 0x01c9 and routes it through FUN_004E0240 to the Zone "
            "forwarder FUN_00DAE010; application_size=32; builder_fields=linked-list iteration "
            "with four qwords copied from param_2; semantic_boundary=the blacklist window handler calls this builder to add a name and server policy is unresolved; "
            "prior_packet_label=AddRemoveSocialPacket; prior_label=MapClientOpcode::AddBlacklist; "
            "conflict=inherited social noun agrees with the blacklist window handler trace, which supersedes the earlier Mail/Letter caller reading; "
            "naming=placeholder retained; client_only=producer construction does not establish "
            "server behavior; client_re_evidence=xivl-client-structs:manifests/c2s_emit_sites.json#byOpcode.0x01C9; "
            "client_role_evidence=xivl-client-structs:manifests/cluster_refinements_unobserved.json#0x01c9"
        ),
    },
    "0x01ca": {
        "names": ("AddRemoveSocialPacket", "_0x01CAHandler"),
        "name": "_0x01CAHandler",
        "function": "FUN_004B7D70",
        "confidence": "decomp_routed",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004B7D70 builds a 0x30-byte "
            "inner record for opcode 0x01ca and routes it through FUN_004E0240 to the Zone "
            "forwarder FUN_00DAE010; application_size=32; builder_fields=four qwords copied "
            "from param_2; semantic_boundary=the blacklist window handler calls this builder to remove a name and server policy is unresolved; "
            "prior_packet_label=AddRemoveSocialPacket; prior_label=MapClientOpcode::RemoveBlacklist; "
            "conflict=inherited social noun agrees with the blacklist window handler trace, which supersedes the earlier Mail/Letter caller reading; "
            "naming=placeholder retained; client_only=producer construction does not establish "
            "server behavior; client_re_evidence=xivl-client-structs:manifests/c2s_emit_sites.json#byOpcode.0x01CA; "
            "client_role_evidence=xivl-client-structs:manifests/cluster_refinements_unobserved.json#0x01ca"
        ),
    },
    "0x01cb": {
        "names": ("_0x01CBHandler",),
        "name": "_0x01CBHandler",
        "function": "FUN_004CA100",
        "confidence": "decomp_routed",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004CA100 builds a 0x18-byte inner "
            "record for opcode 0x01cb and routes it through FUN_004E0240 to the Zone forwarder "
            "FUN_00DAE010; application_size=8; builder_fields=one state field copied from "
            "object offset 0xc40 with remaining application bytes unresolved; producer_behavior=state "
            "gates and self-actor/login callers establish a startup state-machine step; "
            "prior_label=MapClientOpcode::BlacklistRequest; conflict=inherited implementation anchor is not independent retail evidence; "
            "semantic_boundary=this is the blacklist page request, identified by its reply; naming=placeholder retained; client_only=producer "
            "state transitions do not establish server policy; client_re_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-1071"
        ),
    },
    "0x01cc": {
        "names": ("AddRemoveSocialPacket", "_0x01CCHandler"),
        "name": "_0x01CCHandler",
        "function": "FUN_004CA1B0",
        "confidence": "decomp_routed",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004CA1B0 builds a 0x30-byte "
            "inner record for opcode 0x01cc and routes it through FUN_004E0240 to the Zone "
            "forwarder FUN_00DAE010; application_size=32; builder_fields=linked-list iteration "
            "with four qwords; "
            "prior_packet_label=AddRemoveSocialPacket; prior_label=MapClientOpcode::AddFriendlist; "
            "conflict=inherited social noun agrees with the friend window handler trace, which supersedes the earlier Mail/Letter caller reading; "
            "semantic_boundary=the friend window handler calls this builder to add a friend by name and server policy is unresolved; naming=placeholder retained; client_only=producer construction does "
            "not establish server behavior; client_re_evidence=xivl-client-structs:manifests/c2s_emit_sites.json#byOpcode.0x01CC; "
            "client_role_evidence=xivl-client-structs:manifests/cluster_refinements_unobserved.json#0x01cc"
        ),
    },
    "0x01cd": {
        "names": ("AddRemoveSocialPacket", "_0x01CDHandler"),
        "name": "_0x01CDHandler",
        "function": "FUN_004B7E30",
        "confidence": "blocked",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004B7E30 contains a 0x30-byte "
            "inner-record builder for opcode 0x01cd and a route through FUN_004E0240 to the Zone "
            "forwarder FUN_00DAE010; application_size=32; builder_fields=four qwords; "
            "evidence_conflict=an earlier reference and byte-pattern pass reported no references, which the friend window handler trace supersedes; "
            "prior_packet_label=AddRemoveSocialPacket; prior_label=MapClientOpcode::RemoveFriendlist; "
            "conflict=inherited implementation anchor is not independent retail evidence; "
            "semantic_boundary=the friend window handler calls this builder to remove a friend by name, with runtime delivery and server policy unresolved; naming=placeholder retained; client_only=producer construction does not establish server behavior; client_re_evidence=xivl-client-structs:manifests/c2s_emit_sites.json#byOpcode.0x01CD; "
            "client_conflict_evidence=xivl-client-structs:manifests/cluster_refinements_unresolved.json#0x01cd"
        ),
    },
    "0x01ce": {
        "names": ("_0x01CEHandler",),
        "name": "_0x01CEHandler",
        "function": "FUN_004CA730",
        "confidence": "decomp_routed",
        "notes": (
            "no_pcap_evidence; retail_client_analysis=FUN_004CA730 builds a 0x18-byte inner "
            "record for opcode 0x01ce and routes it through FUN_004E0240 to the Zone forwarder "
            "FUN_00DAE010; application_size=8; builder_fields=one state field copied from object "
            "offset 0xcb0 with remaining application bytes unresolved; producer_behavior=state gate "
            "and login/UI callers establish a startup or social state-machine step; "
            "prior_label=MapClientOpcode::FriendlistRequest; conflict=inherited implementation anchor is not independent retail evidence; "
            "semantic_boundary=this is the friend list page request, identified by its reply; naming=placeholder retained; client_only=producer state transitions do not "
            "establish server policy; client_re_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-1072"
        ),
    },
    "0x01cf": {
        "names": ("_0x01CFHandler",),
        "name": "_0x01CFHandler",
        "function": "FUN_004B7EF0",
        "confidence": "decomp_routed",
        "notes": (
            "retail_client_analysis=FUN_004B7EF0 builds a 0x18-byte inner record for opcode "
            "0x01cf and routes it through FUN_004E0240 to the Zone forwarder FUN_00DAE010; "
            "application_size=8; builder_fields=one state field copied from object offset 0xcb0 "
            "with remaining application bytes unresolved; producer_behavior=state gate with the s2c 0x01CF reply handler and the friend list window entry handler as callers; "
            "prior_label=MapClientOpcode::FriendStatusRequest; conflict=inherited implementation anchor is not independent retail evidence; "
            "semantic_boundary=the request is for friend online-status pages, while capture scenarios do not establish causality or server policy; naming=placeholder retained; client_only=producer state "
            "transitions do not establish server behavior; client_re_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-1073; "
            "capture_layout_evidence=xivl-captures:derived/payload_layouts.json#layouts.c2s.0x01cf"
        ),
    },
}
LOCAL_DECOMP_ANCHOR_EVIDENCE = {
    "FUN_0075ECD0": "data/client_opcode_semantics.json#c2s-0135",
    "FUN_00576560": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0545",
    "FUN_00576250": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0564",
    "FUN_0089F530": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0029",
    "FUN_0089F430": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0031",
    "FUN_0089D180": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0033",
    "FUN_0089D980": "data/vendor/client-structs/bcsy-opcode-bindings.json#BCS-Y-0734",
}
UNSUPPORTED_NOTE_PREFIXES = (
    "processor_evidence=",
    "case_comment=",
    "dispatch_only_no_packet_class",
)

OVERRIDES = [
    (
        "MapClientbound",
        "0x01fd",
        "_0x01FD",
        "",
        "no_pcap_evidence; dispatch_range_evidence=data/zone_dispatch_map.json#dispatcher "
        "range_max_opcode 0x01f6; static_opcode_bounds=no dedicated slot in zone dummy "
        "dispatcher range 0x0001..0x01f6 and FUN_00DBFD10 drives only no-op stubs; "
        "static_consumer_scan=direct switches FUN_004DC690 (highest case 0x01a8) and "
        "FUN_004CE190 (highest case 0x01e1) have no real consumer; "
        "static_opcode_compare=none_found; scan_boundary=absence is a lower bound from "
        "static references and computed or vtable transfers are not excluded; "
        "evidence=xivl-decomp:docs/net/opcode-handling-bounds.md; evidence_tier=STATIC",
    ),
    (
        "MapServerbound",
        "0x0001",
        "PingPacket",
        "corpus request_response_pairs.json: 3329 c2s 0x0001 firings; top responses s2c "
        "0x0190 (1288 pairs, 38%), 0x0137 (423/12%), 0x00d0 (242/7%). Likely "
        "heartbeat/keepalive with paired periodic updates. | "
        "decomp_source=tierc_outbound_scan; bcsy_ref=BCS-Y-0314; evidence=FUN_004E20A0 "
        "(Zone tick handler) emits opcode 0x0001 size 0x28 via thunk_FUN_004E0240 -> "
        "FUN_004E0240 (BCS-Y-0312, Tier-C wrapper) -> FUN_00DAE010 (BCS-Y-0304, Zone "
        "generic forwarder). The stack record at the thunk call site has local_1160 = 1 "
        "(opcode) and local_115c = 0x28 (size). This is an INDIRECT Tier-D binding via the "
        "Tier-C wrapper path - the previously-named PingPacket entry is confirmed at the "
        "emission site here.; likely_role=Map channel keepalive / ping (c2s, in tick loop) "
        "| pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.",
        "retail_client_analysis=FUN_004E20A0 periodic construction sends through 0x004E24E7"
        " -> FUN_004DD660 -> FUN_004E0240 -> FUN_00DAE010; application_extent=24 bytes "
        "after the 16-byte game-message prefix, within a 56-byte subpacket; field_map=u32 "
        "timeGetTime result at application+0 followed by 20 explicitly zeroed bytes at "
        "application+4; producer_evidence=xivl-decomp:docs/net/periodic-map-0001.md; "
        "clock_boundary=the __time64-based send trigger is separate from the four-byte wire"
        " clock; trigger_boundary=the path follows the queue drain and does not require "
        "that no inbound packet was processed earlier in the invocation; "
        "retained_correlation=xivl-captures:derived/request_response_pairs.json reports "
        "3371 numeric c2s 0x0001 events and a 200ms window, with 1288 pairs with s2c 0x0190"
        " (38%), 423 with s2c 0x0137 (13%) and 242 with s2c 0x00d0 (7%); "
        "semantic_boundary=overlapping timing correlations do not establish a causal reply,"
        " ping/pong identity, server echo, sequence meaning, cadence policy or guaranteed "
        "delivery; naming=PingPacket retained as a lookup label without retail semantic "
        "confirmation; pcap_observations merged from xivl-client-structs "
        "pcap_opcode_evidence.json.",
    ),
    (
        "LobbyClientbound",
        "0x0002",
        "Error",
        "implementationServiceRelabel=same_wire_integer_used_by_World/Map_at_0x0002; no_reference_Lobby_Server_packet_class_at_this_opcode; not_a_parity_discrepancy; no_pcap_evidence",
        "implementationServiceRelabel=same_wire_integer_used_by_World/Map_at_0x0002; no_reference_Lobby_Server_packet_class_at_this_opcode; not_a_parity_discrepancy; no_pcap_evidence",
    ),
    (
        "WorldClientbound",
        "0x0002",
        "_0x2Packet",
        "no_pcap_evidence",
        "no_pcap_evidence; implementationServiceRelabel=LobbyOpcode::Error_at_lobby_clientbound_same_wire_integer; not_a_parity_discrepancy",
    ),
    (
        "MapServerbound",
        "0x0002",
        "_0x0002Handler",
        "no_pcap_evidence; implementationServiceRelabel=LobbyOpcode::Error_at_lob"
        "by_clientbound_same_wire_integer; not_a_parity_discrepancy; "
        "native_record_producer=FUN_004E3910 writes record value 2 and size 0x28;"
        " header_binding=Zone constructors store that value at builder+0x1c and "
        "vtable slot2 FUN_00DC1BE0 writes its low16 to game-header+2 with tag "
        "0x0014; finalization=slot3 FUN_00DC1C10 and its two no-store helpers "
        "preserve the opcode through FUN_00DB06A0 submission to FUN_00DAF920; "
        "application_extent=24 bytes within a statically implied 56-byte "
        "subpacket; builder_fields=one caller u32 and two qwords totaling 16 "
        "supplied bytes; tail_boundary=the final application u32 is not written "
        "by this builder and its caller initialization and selected value remain "
        "unknown; semantic_boundary=the native Map serverbound 0x0002 route is "
        "bound, while a login/handshake name, final-u32 selector meaning, "
        "response policy, delivery and client acceptance remain unproved; "
        "naming=placeholder retained; "
        "native_record_evidence=xivl-decomp:docs/net/zone-value-two-record.md; "
        "header_binding_evidence=xivl-decomp:docs/net/zone-outbound-header.md; "
        "next_static_edge=the specific caller input values and final-u32 "
        "initialization",
        "implementationServiceRelabel=LobbyOpcode::Error_at_lobby_clientbound_sam"
        "e_wire_integer; not_a_parity_discrepancy; "
        "native_record_producer=FUN_004E3910 writes record value 2 and size 0x28;"
        " header_binding=Zone constructors store that value at builder+0x1c and "
        "vtable slot2 FUN_00DC1BE0 writes its low16 to game-header+2 with tag "
        "0x0014; finalization=slot3 FUN_00DC1C10 and its two no-store helpers "
        "preserve the opcode through FUN_00DB06A0 submission to FUN_00DAF920; "
        "application_extent=24 bytes within a statically implied 56-byte "
        "subpacket; builder_fields=one caller u32 and two qwords totaling 16 "
        "supplied bytes; tail_boundary=the final application u32 is not written "
        "by this builder and its caller initialization and required value remain "
        "unknown; semantic_boundary=the native Map serverbound 0x0002 route is "
        "bound, while a login/handshake name, final-u32 selector meaning, "
        "response policy, delivery and client acceptance remain unproved; "
        "naming=placeholder retained; "
        "native_record_evidence=xivl-decomp:docs/net/zone-value-two-record.md; "
        "header_binding_evidence=xivl-decomp:docs/net/zone-outbound-header.md; "
        "next_static_edge=the specific caller input values and final-u32 "
        "initialization",
    ),
    (
        "MapClientbound",
        "0x0002",
        "_0x02Packet",
        "no_pcap_evidence",
        "no_pcap_evidence; implementationServiceRelabel=LobbyOpcode::Error_at_lobby_clientbound_same_wire_integer; not_a_parity_discrepancy",
    ),
    (
        "WorldMapBackend",
        "0x100a",
        "ErrorPacket",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1010",
        "_0x1010",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1011",
        "_0x1011",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1020",
        "PartyModifyPacket",
        "backend_direction=map_to_world; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "backend_direction=map_to_world; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1020",
        "PartySyncPacket",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1025",
        "CreateLinkshellPacket",
        "backend_direction=map_to_world; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "backend_direction=map_to_world; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1025",
        "LinkshellResultPacket",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "backend_direction=world_to_map; no_pcap_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "WorldMapBackend",
        "0x1fff",
        "_0x1FFF",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
        "no_retail_evidence; structural_backbone_no_client_pcap_resolution_possible",
    ),
    (
        "MapClientbound",
        "0x0147",
        "_0x0147",
        "",
        "historical_interpretation=InventorySetEndPacket; "
        "historical_implementation_anchor=MapServerOpcode::InventorySetEnd; "
        "historical_status=unverified prior catalog association, retained as provenance only; "
        "naming=placeholder retained because packet identity is unconfirmed; "
        "capture_layout_evidence=data/vendor/captures/payload_layouts.json#layouts.s2c.0x0147; "
        "capture_sample_evidence=data/vendor/captures/payload_samples.json#samples.s2c.0x0147; "
        "retail_dispatch_evidence=data/zone_dispatch_map.json#cases.65 (case 65 routes to slot 67); "
        "default_callback_evidence=xivl-decomp:config/ffxivgame.vtable_slots.jsonl#83702 "
        "(ZoneProtoDownDummyCallback slot 67); "
        "default_callback_body=xivl-decomp:asm/ffxivgame/009b8900_FUN_00db8900.s#1-6 (RET 0xc); "
        "runtime_callback_boundary=xivl-decomp:asm/ffxivgame/009ae520_FUN_00dae520.s#26 selects "
        "DummyCallback for one dispatcher call; other runtime callback selection remains unresolved",
    ),
    (
        "MapServerbound",
        "0x0003",
        "ChatMessagePacket",
        "decomp_source=tierc_outbound_scan; bcsy_ref=BCS-Y-0313; evidence=FUN_004E0320 emits opcode "
        "0x0003 size 0x230 (560 bytes, the largest single-opcode emitter on the direct FUN_00DAE010 "
        "path). 438-byte function at VA 0x004E0320 with sole caller FUN_004D8160. Stack record: "
        "local_ac0=3 (opcode), local_abc=0x230 (size). Body block of 0x200 bytes loaded from "
        "FUN_00445210/FUN_004451F0 (string-pool source) via _memset + _memcpy.; likely_role=Map state "
        "push (large 512-byte body block)",
        "decomp_source=tierc_outbound_scan; bcsy_ref=BCS-Y-0313; evidence=FUN_004E0320 emits opcode "
        "0x0003 internal builder-record size 0x230 (560 bytes, the largest single-opcode emitter on the"
        " direct FUN_00DAE010 path). 438-byte function at VA 0x004E0320 with sole caller FUN_004D8160. "
        "Stack record: local_ac0=3 (opcode), local_abc=0x230 (size). Body block of 0x200 bytes loaded "
        "from FUN_00445210/FUN_004451F0 (string-pool source) via _memset + _memcpy. Retail Map-main c2s"
        " specimens in "
        "xivl-captures:studies/m9-corpus-research/derived/verdicts.md#map-main-client-to-server-0x0003 "
        "retain selector u32 1 (Say) or 2 (Shout), text[512], and an opaque prefix/tail in 576-byte "
        "subevents. Their 552-byte normalized body retains the final eight bytes of the 16-byte game "
        "header; the internal builder-record size is a different extent.; likely_role=Map Say/Shout "
        "chat request (retained selectors 1 and 2)",
    ),
    (
        "WorldServerbound",
        "0x00c9",
        "SelectedGroupChatMessagePacket",
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.; "
        "bcsy_ref=BCS-Y-0309; exact 0x228 subpacket and 0x210 application: selector u32 10 at +0x00, "
        "zero u32 at +0x04, selected Group entry token u32 at +0x08, NUL-terminated UTF-8 message[512] "
        "at +0x0c, and opaque tail[4] at +0x20c; FUN_006C0590 selects the token from a Group-owned "
        "entry table and FUN_006C13D0 matches it in a Group-record vector; FUN_006CBDD0 constructs the "
        "same +0x70 token vector for ordinary and linkshell-specific EntryBuilder paths; DesktopWidget "
        "chatDirect mode 5 supplies MyPlayer:getCommunityGroupCurrent(20002) and index 1 to "
        "MyPlayer:_chat; mode 4 supplies the party Group and index 1. "
        "CharaBaseClass:getCommunityGroupCurrent calls _getExtendedTemporaryGroupCurrent, whose native "
        "binding and MyPlayer slot 38 resolve the current Group through FUN_006C20C0. FUN_006E91F0 "
        "retrieves ExecuteParameters selectors 2 and 3, decrements the one-based index, and reads the "
        "supplied Group token through FUN_006C0590. This joins the active player-linkshell state to "
        "the same 0x00c9 emitter, without a retained retail linkshell specimen or recovered server "
        "routing policy. "
        "producer_evidence=xivl-decomp@553b27eff1e9c661c731b982691ead59b556a8e9:docs/net/wire-protocol.md#world-chat-selected-group-route; the token is not proven to be an actor, party, linkshell, or sender identifier; an empty message reaches emission because FUN_00C99B80 accepts an initial NUL and no later nonempty check exists; application_basis=normalized body retains final eight bytes of the 16-byte game-message header; capture_contract=xivl-captures:studies/world-party-chat-00c9-contract/derived/field-matrix.csv"
        "",
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.; "
        "bcsy_ref=BCS-Y-0309; exact 0x228 subpacket and 0x210-byte legacy normalized body (subpacket "
        "+0x18): header u32 10 at +0x00, zero u32 at +0x04, selected Group entry token u32 at +0x08, "
        "NUL-terminated UTF-8 message[512] at +0x0c, and opaque tail[4] at +0x20c; FUN_006C0590 "
        "selects the token from a Group-owned entry table and FUN_006C13D0 matches it in a "
        "Group-record vector; FUN_006CBDD0 constructs the same +0x70 token vector for ordinary and "
        "linkshell-specific EntryBuilder paths; DesktopWidget chatDirect mode 5 supplies "
        "MyPlayer:getCommunityGroupCurrent(20002) and index 1 to MyPlayer:_chat; mode 4 supplies the "
        "party Group and index 1. CharaBaseClass:getCommunityGroupCurrent calls "
        "_getExtendedTemporaryGroupCurrent, whose native binding and MyPlayer slot 38 resolve the "
        "current Group through FUN_006C20C0. FUN_006E91F0 retrieves ExecuteParameters selectors 2 and "
        "3, decrements the one-based index, and reads the supplied Group token through FUN_006C0590. "
        "This joins the active player-linkshell state to the same 0x00c9 emitter, without a retained "
        "retail linkshell specimen or recovered server routing policy. "
        "producer_evidence=xivl-decomp@553b27eff1e9c661c731b982691ead59b556a8e9:docs/net/wire-protocol.md#world-chat-selected-group-route; the token is not proven to be an actor, party, linkshell, or sender identifier; an empty message reaches emission because FUN_00C99B80 accepts an initial NUL and no later nonempty check exists; legacy_body_basis=the listed offsets retain the final eight bytes of the 16-byte game-message header; actual_application=520 bytes at subpacket +0x20, selected Group entry token u32 at +0x00, message[512] at +0x04, and opaque tail[4] at +0x204; header_word=literal u32 10 at game-message +0x08; capture_contract=xivl-captures:studies/world-party-chat-00c9-contract/derived/field-matrix.csv; framing_evidence=xivl-decomp@62a7838e4ceb7b94250924848e1722bbbc05cd7b:docs/net/chat-outbound-header.md"
        "",
    ),
    (
        "WorldClientbound",
        "0x00c9",
        "SelectedGroupChatMessagePacket",
        "World Chat s2c 0x00c9 relay, observed 26 times across party_battle_leve.pcapng and "
        "war_quest_update2.pcapng. Exact 0x248 subpacket and 0x230 application: selector u32 10 at "
        "+0x00, zero u32 at +0x04, selected Group entry token u32 at +0x08, senderName[32] at +0x0c, "
        "message[512] at +0x2c, and zero tail[4] at +0x22c. FUN_004D8D10 case VA 0x004D8E7B passes the "
        "full token to FUN_005754E0 -> FUN_006C7B80 and drops the message when lookup returns zero. "
        "FUN_006C13D0 matches it in a Group-record u32 vector at +0x74; the match index selects a u16 "
        "presentation value from a secondary node range at +0x28. FUN_006CBDD0 constructs that token "
        "vector for both ordinary and linkshell-specific EntryBuilder paths. This proves linkshell "
        "mechanism compatibility and a selected Group entry-token lookup, not an actor, party, "
        "linkshell, or sender identifier or the presentation enum values. DesktopWidget chatDirect "
        "mode 5 supplies MyPlayer:getCommunityGroupCurrent(20002) and index 1 to MyPlayer:_chat; mode "
        "4 supplies the party Group and index 1. CharaBaseClass:getCommunityGroupCurrent calls "
        "_getExtendedTemporaryGroupCurrent, whose native binding and MyPlayer slot 38 resolve the "
        "current Group through FUN_006C20C0. FUN_006E91F0 retrieves ExecuteParameters selectors 2 and "
        "3, decrements the one-based index, and reads the supplied Group token through FUN_006C0590. "
        "This joins the active player-linkshell state to the same 0x00c9 emitter, without a retained "
        "retail linkshell specimen or recovered server routing policy. Producer evidence: "
        "xivl-decomp@553b27eff1e9c661c731b982691ead59b556a8e9:docs/net/wire-protocol.md#world-chat-selected-group-route. Server recipient selection, presence, echo, offline behavior, and cross-zone behavior remain unknown. Application offsets use the normalized body that retains the final eight bytes of the 16-byte game-message header; the direction-specific matrix is xivl-captures:studies/world-party-chat-00c9-contract/derived/field-matrix.csv."
        "",
        "World Chat s2c 0x00c9 relay, observed 26 times across party_battle_leve.pcapng and "
        "war_quest_update2.pcapng. Exact 0x248 subpacket and 0x230-byte legacy normalized body "
        "(subpacket +0x18): header u32 10 at +0x00, zero u32 at +0x04, selected Group entry token u32 "
        "at +0x08, senderName[32] at +0x0c, message[512] at +0x2c, and zero tail[4] at +0x22c. "
        "FUN_004D8D10 case VA 0x004D8E7B passes the full token to FUN_005754E0 -> FUN_006C7B80 and "
        "drops the message when lookup returns zero. FUN_006C13D0 matches it in a Group-record u32 "
        "vector at +0x74; the match index selects a u16 presentation value from a secondary node range "
        "at +0x28. FUN_006CBDD0 constructs that token vector for both ordinary and linkshell-specific "
        "EntryBuilder paths. This proves linkshell mechanism compatibility and a selected Group "
        "entry-token lookup, not an actor, party, linkshell, or sender identifier or the presentation "
        "enum values. DesktopWidget chatDirect mode 5 supplies "
        "MyPlayer:getCommunityGroupCurrent(20002) and index 1 to MyPlayer:_chat; mode 4 supplies the "
        "party Group and index 1. CharaBaseClass:getCommunityGroupCurrent calls "
        "_getExtendedTemporaryGroupCurrent, whose native binding and MyPlayer slot 38 resolve the "
        "current Group through FUN_006C20C0. FUN_006E91F0 retrieves ExecuteParameters selectors 2 and "
        "3, decrements the one-based index, and reads the supplied Group token through FUN_006C0590. "
        "This joins the active player-linkshell state to the same 0x00c9 emitter, without a retained "
        "retail linkshell specimen or recovered server routing policy. Producer evidence: "
        "xivl-decomp@553b27eff1e9c661c731b982691ead59b556a8e9:docs/net/wire-protocol.md#world-chat-selected-group-route. Server recipient selection, presence, echo, offline behavior, and cross-zone behavior remain unknown. The listed offsets use the legacy normalized body that retains the final eight bytes of the 16-byte game-message header. The actual application is 552 bytes at subpacket +0x20: selected Group entry token u32 at +0x00, senderName[32] at +0x04, message[512] at +0x24, and zero tail[4] at +0x224; the header u32 10 is at game-message +0x08; the direction-specific matrix is xivl-captures:studies/world-party-chat-00c9-contract/derived/field-matrix.csv.; framing_evidence=xivl-decomp@62a7838e4ceb7b94250924848e1722bbbc05cd7b:docs/net/chat-outbound-header.md"
        "",
    ),
    (
        "MapServerbound",
        "0x00ca",
        "UpdatePlayerPositionPacket",
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0321 + BCS-Y-0324 summary; "
        "evidence=Tier-D emitter FUN_004DC690 (3364-byte host function, sole caller "
        "FUN_004E20A0 = BCS-Y-0314) emits opcode 0x00CA via record-builder FUN_004dd620: "
        "`uVar6 = FUN_004dd620((int)_Var13, &local_9f4); FUN_004E0240(uVar6, 0xCA, 0)`. "
        "Size determined by FUN_004dd620 (not hardcoded at caller). NOTE this is OUTSIDE "
        "the 0x01C3..0x01DF cluster - separate lower-range opcode.; likely_role=Map "
        "position update through the helper-built production path | "
        "decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0328 + BCS-Y-0321; "
        "evidence=Cross-confirmation (second emission site): BCS-Y-0321 documented "
        "FUN_004DC690 (3364B helper-built path via FUN_004dd620); BCS-Y-0328 confirms "
        "FUN_00589030 (stack-record path via FUN_004D6D10 thunk) emits the same opcode "
        "0x00CA size 0x30. The same opcode has two distinct production paths in the binary "
        "- normal stack-record (FUN_00589030) and large-context helper-built (FUN_004DC690 "
        "from tick handler FUN_004E20A0 / BCS-Y-0314).; likely_role=Map position update "
        "(internal record size 0x30, two production paths) | pcap_observations merged from "
        "xivl-client-structs pcap_opcode_evidence.json.; "
        "field_contract=xivl-client-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x00ca;"
        " application_extent=32 bytes after the 16-byte game-message prefix; "
        "selected_builder_fields=FUN_004DD620 exposes an eight-byte time container at +0, "
        "float x/y/z/rotation at +8/+12/+16/+20, u16 state at +24, and six uninterpreted "
        "bytes at +26; time_boundary=the retained low-dword __time64 write does not "
        "establish additional precision; semantic_boundary=movement enums, units and "
        "cadence policy are not established by this field geometry",
        "client_context=Position producer geometry; producer=Published production sites are"
        " FUN_00589030, the FUN_004DC690 case-7 path using FUN_004DD620, and FUN_0058E0C0 "
        "case 0x51. The dispatcher is a host of one embedded emit, not a standalone "
        "position emitter.; field_geometry=IPC 48 bytes; application 32 bytes: eight-byte "
        "time container at +0, floats at +8/+12/+16/+20, u16 state at +24, six unresolved "
        "bytes at +26.; "
        "client_contract=xivl-client-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x00ca;"
        " "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The documented low-dword __time64 write does not establish "
        "additional precision. Movement enums, units and cadence policy remain unresolved.;"
        " confidence_boundary=the native emitter anchor does not confirm the retained "
        "packet name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0321 + BCS-Y-0324 summary; "
        "decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0328 + BCS-Y-0321; "
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.; "
        "related_catalog_refs=BCS-Y-0314",
    ),
    (
        "MapServerbound",
        "0x0133",
        "GroupWorkUpdatePacket",
        "role=client-to-server actor/group work update; the client sends one when it first observes a "
        "group or actor and asks the server to register that actor's event handlers. Same wire integer "
        "as the outbound generic-data opcode, disambiguated by direction. Observed across 16 captures, "
        "72-byte packet; corpus request_response_pairs.json: 268 total c2s 0x0133 firings paired with "
        "s2c responses within 200ms; top response is s2c 0x0137 SetActorProperty (180 pairs, 67% "
        "c2sShare = action command reliably triggers property update). Also reliably triggers s2c "
        "0x00CC (161 pairs, 60%) and 0x0134 (161 pairs, 60%) - composite 5+ packet response. | "
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.",
        "role=client-side Group work emission with unresolved caller-word semantics; "
        "producer=FUN_0075E950 copies two supplied u32 values followed by 32 staged bytes and sends "
        "through FUN_004D6D30->FUN_004E0240; application_extent=40 bytes after the 16-byte game-message"
        " prefix, within a 72-byte subpacket; "
        "producer_evidence=xivl-client-structs:manifests/op0133_groupcreated_emitter.json; "
        "bounded_caller=a Group ring-drain ADD route reaches the builder through "
        "FUN_006C8CF0/FUN_006C72E0; "
        "caller_evidence=xivl-client-structs:docs/client-architecture.md#zone-actor-binding-and-lua-class-readiness;"
        " field_boundary=the two caller dwords and copied buffer do not establish a universal actor ID,"
        " sequence, timestamp, transition mode or property path; "
        "retained_correlation=xivl-captures:derived/request_response_pairs.json reports 270 numeric "
        "c2s 0x0133 events and a 200ms window, with 180 pairs with s2c 0x0137 (67%), 161 with s2c "
        "0x00cc (60%) and 161 with s2c 0x0134 (60%); causality_boundary=these overlapping timing "
        "correlations do not prove that this packet requests handler registration or triggers the "
        "later packets; scope_boundary=the cited Group-ADD route bounds one client "
        "producer example, while the numeric-c2s correlation product does not independently prove "
        "Map attribution for every event; existing World/Map capture-attribution qualifications "
        "remain; pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.",
    ),
    (
        "WorldServerbound",
        "0x0133",
        "GroupWorkUpdatePacket",
        "role=client-to-server actor/group work update; the client sends one when it first observes a "
        "group or actor and asks the server to register that actor's event handlers. Same wire integer "
        "as the outbound generic-data opcode, disambiguated by direction. Captured payload is a u64 "
        "actor/group id plus a 16-byte ASCII event name and 16-byte reserved tail; observed across 15 captures",
        "role=retained World work-update lookup with unresolved channel-specific producer and semantics; "
        "capture_boundary=the retained 15-name cohort and 72-byte length list came from a merged numeric "
        "opcode product, not an independently authenticated Chat-lane witness; "
        "lane_evidence=xivl-captures:derived/lane_observations.json#lanes/main/c2s/0x0133; "
        "lane_revision=773697caf6edfd3a2da8ecf6a91d9fe5b70b7b05; "
        "lane_result=270 main-lane c2s events across 16 captures, no chat- or unknown-lane c2s entry; "
        "producer_boundary=xivl-client-structs:manifests/op0133_groupcreated_emitter.json publishes "
        "FUN_0075E950 through the Map send path, with two unnamed caller u32 values and 32 staged bytes; "
        "semantic_boundary=that Map producer and the numeric timing correlations do not establish a "
        "World actor/group ID, ASCII event-name field, reserved tail or handler-registration request; "
        "identity_boundary=lookup name, implementation lineage, legacy cohorts and length list are retained "
        "without a World native anchor or new retail confirmation",
    ),
    (
        "MapServerbound",
        "0x0007",
        "ZoneInCompletePacket",
        "| decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0330; evidence=Dual-site "
        "Tier-D emission: FUN_00586F40 (gated on DAT_01338D28 == 0, initial-once with "
        "timestamp via __time64) and FUN_00586FB0 (unconditional fallback) both build stack"
        " record `local_8b0=7, local_8ac=0x18, local_898=timestamp, "
        "local_894=param/0xFFFFFFFF` and call FUN_004D6CF0 (BCS-Y-0323 gating thunk) -> "
        "FUN_004E0240 (BCS-Y-0312) -> FUN_00DAE010 (BCS-Y-0304, Zone Tier-B). Pattern "
        "suggests keepalive/connection-state ping.; likely_role=Map channel "
        "connection-state ping / keepalive (c2s, dual emission with retry fallback) | "
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.",
        "client_context=Dual timestamp/caller-word emission; producer=FUN_00586F40 is gated"
        " on DAT_01338D28 == 0; FUN_00586FB0 supplies the fallback. Both reach FUN_004D6CF0"
        " -> FUN_004E0240 -> FUN_00DAE010.; field_geometry=IPC 24 bytes; application 8 "
        "bytes: __time64-derived u32 at +0 and caller u32 or 0xFFFFFFFF at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0028; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=Keepalive, zone-completion effects, seed meanings and higher "
        "time precision are not established.; confidence_boundary=the native emitter anchor"
        " does not confirm the retained packet name, implementation label, server policy or"
        " acceptance; decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0330; "
        "pcap_observations merged from xivl-client-structs pcap_opcode_evidence.json.; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312,BCS-Y-0323",
    ),
    (
        "MapServerbound",
        "0x00cc",
        "LockTargetPacket",
        "corpus request_response_pairs.json: 66 c2s 0x00CC LockTarget firings; top "
        "responses s2c 0x0190 (116/175% c2sShare indicating multi-response), 0x0001 "
        "(23/34%), 0x00d3 (21/31%). LockTarget triggers actor-state + heartbeat + "
        "target-time update.",
        "client_context=Target-control producer with unresolved tail; producer=Both "
        "retained FUN_00561BB0 branches build 0x00CC and reach FUN_004D6D10 -> "
        "FUN_004E0240; one writes 0xC0000000 and the other an object-ID-style word.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: actor-ID-style u32 at +0 and "
        "four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x00cc;"
        " "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The selected pass did not find an explicit trailing-word write;"
        " universal noninitialization and a lock-kind enum are unproved. Numeric timing "
        "correlations do not prove a causal response.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation label, "
        "server policy or acceptance",
    ),
    (
        "MapServerbound",
        "0x00cd",
        "SetTargetPacket",
        "",
        "client_context=Two-word target-control producer; producer=FUN_0075EB30 and "
        "FUN_00562D30 write the same two-dword application. The former reaches FUN_004D6D10"
        " -> FUN_004E0240.; field_geometry=IPC 24 bytes; application 8 bytes: "
        "object-ID-style u32 at +0 and a second target-control u32 at +4.; "
        "client_contract=xivl-client-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x00cd;"
        " "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=No target-kind enum or complete value domain is established.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance",
    ),
    (
        "MapServerbound",
        "0x0130",
        "UpdateGroupPacket",
        "client_context=Group update producer variants; "
        "producer=CharaBase._updateGroup reaches FUN_0075E860; "
        "GroupBase._updateMemberAndInformation reaches FUN_0075E8D0. Both use "
        "FUN_004D6D30 -> FUN_004E0240 -> FUN_00DAE010.; field_geometry=IPC 32 "
        "bytes; application 16 bytes in four unnamed u32 fields. FUN_0075E860 "
        "zeros the last two; FUN_0075E8D0 fills all four.; client_contract=xivl-c"
        "lient-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x0"
        "130; framing_contract=xivl-client-structs:docs/search-recruitment-wire-c"
        "ontract.md#outbound-framing; semantic_boundary=Group policy and field "
        "nouns remain unresolved. The retained catalog length 32 is the legacy "
        "builder totalSize; the selected native framing implies a 48-byte "
        "subevent, not a new capture observation.; confidence_boundary=the native"
        " emitter anchor does not confirm the retained packet name, "
        "implementation label, server policy or acceptance; "
        "decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0329; "
        "related_catalog_refs=BCS-Y-0323,BCS-Y-0380,BCS-Y-0382",
        "client_context=Group update producer variants; "
        "producer=CharaBase._updateGroup reaches FUN_0075E860; "
        "GroupBase._updateMemberAndInformation reaches FUN_0075E8D0. Both use "
        "FUN_004D6D30 -> FUN_004E0240 -> FUN_00DAE010.; field_geometry=IPC 32 "
        "bytes; application 16 bytes in four unnamed u32 fields. FUN_0075E860 "
        "zeros the last two; FUN_0075E8D0 fills all four.; client_contract=xivl-c"
        "lient-structs:manifests/c2s_payload_decoding.json#payloadStructs.c2s_0x0"
        "130; framing_contract=xivl-client-structs:docs/search-recruitment-wire-c"
        "ontract.md#outbound-framing; semantic_boundary=Group policy and field "
        "nouns remain unresolved. The declared builder size is 32; selected "
        "native framing implies a 48-byte subevent. No retained Map capture "
        "witness establishes an observed size.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation"
        " label, server policy or acceptance; "
        "decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0329; "
        "related_catalog_refs=BCS-Y-0323,BCS-Y-0380,BCS-Y-0382",
    ),
    (
        "MapServerbound",
        "0x01c3",
        "StartRecruitingRequestPacket",
        "no_pcap_evidence; decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0318 + "
        "BCS-Y-0324 summary; evidence=Tier-D emitter 0x004B7A20 builds record via helper "
        "`uVar = FUN_004cfd10(...)` then calls FUN_004E0240(uVar, 0x01C3, 0). Size "
        "determined by FUN_004cfd10 (not hardcoded at caller). Routed through Tier-C "
        "wrapper FUN_004E0240 (BCS-Y-0312) -> Tier-B FUN_00DAE010 (BCS-Y-0304).; "
        "likely_role=Map action-system request (0x01C3-0x01DF cluster: combat/skill/action "
        "use; specific role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded recruitment listing post/start context; "
        "producer=FUN_004B7A20 sends the helper-built record from FUN_004CFD10 through "
        "FUN_004E0240.; field_geometry=IPC 464 bytes (0x1D0); application 448 bytes "
        "(0x1C0): three leading u32 values, four three-dword groups, a 96-dword block, and "
        "four unresolved bytes at +0x1BC.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0356; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=Individual field meanings, server listing policy and client "
        "acceptance remain unresolved.; confidence_boundary=the native emitter anchor does "
        "not confirm the retained packet name, implementation label, server policy or "
        "acceptance; decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0318 + BCS-Y-0324 "
        "summary; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01c4",
        "_0x01C4Handler",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B7AD0 sets stack record `local_8b0 = 0x01C4 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01C4, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded recruitment listing-view/browse context; "
        "producer=FUN_004B7AD0 constructs 0x01C4 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: explicitly zero u32 at +0 and "
        "four bytes with no documented write at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0359; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The zero has no established enum meaning; the retained "
        "EndRecruitingRequest implementation label is not retail identity.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01c5",
        "_0x01C5Handler",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B7990 sets stack record `local_8b0 = 0x01C5 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01C5, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded recruitment edit-mode toggle context; "
        "producer=FUN_004B7990 constructs 0x01C5 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: explicitly zero u32 at +0 and "
        "four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0360; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The complete edit operation, zero meaning and server policy are"
        " unresolved; no new packet name is established.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation label, "
        "server policy or acceptance; decomp_source=tierd_outbound_scan; "
        "bcsy_ref=BCS-Y-0324; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01c8",
        "RecruitmentDetailsRequestPacket",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B7B60 sets stack record `local_8b0 = 0x01C8 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01C8, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Neutral recruitment-context emission; "
        "producer=FUN_004B7B60 constructs 0x01C8 from two caller words and reaches "
        "FUN_004E0240.; field_geometry=IPC 24 bytes; application 8 bytes in two "
        "caller-supplied u32 values.; "
        "client_contract=xivl-client-structs:manifests/c2s_emit_sites.json#emit_sites_table;"
        " "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=Retained detailed sources disagree between recruitment-details "
        "and cancellation/leave/withdraw roles. The current structs "
        "method.c463Limits/c467Limits defers a detailed model. Caller action, argument "
        "identities and the exact operation remain unresolved.; confidence_boundary=the "
        "native emitter anchor does not confirm the retained packet name, implementation "
        "label, server policy or acceptance; decomp_source=tierd_outbound_scan; "
        "bcsy_ref=BCS-Y-0324; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d0",
        "FaqListRequestPacket",
        "no_pcap_evidence; decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B7F90 sets stack record `local_8b0 = 0x01D0 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D0, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded Topic/bulletin-board list context; "
        "producer=FUN_004B7F90 constructs 0x01D0 and reaches FUN_004E0240; the first word "
        "comes from provider virtual +0x18.; field_geometry=IPC 24 bytes; application 8 "
        "bytes: provider-result u32 at +0 and four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0351; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=Provider identity and token meaning remain unresolved. The "
        "retained FAQ label is implementation provenance.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation label, "
        "server policy or acceptance; decomp_source=tierd_outbound_scan; "
        "bcsy_ref=BCS-Y-0324; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d1",
        "FaqBodyRequestPacket",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B8030 sets stack record `local_8b0 = 0x01D1 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D1, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded Call/help request context; "
        "producer=FUN_004B8030 constructs 0x01D1 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: explicit caller u32 at +0 and "
        "provider virtual +0x18 result u32 at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0352; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=Voice-call versus help-call semantics and both value domains "
        "remain unresolved; the FAQ label is implementation provenance.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d2",
        "GMTicketIssuesRequestPacket",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B80E0 sets stack record `local_8b0 = 0x01D2 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D2, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded support desk request context; "
        "producer=FUN_004B80E0 constructs 0x01D2 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: provider-result u32 at +0 and "
        "four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0353; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=This is the support desk issue category list request, not a mail send, and server policy is unresolved; the GM-ticket label is implementation provenance.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d3",
        "_0x01D3Handler",
        "no_pcap_evidence; client_context=State-gated neutral emission; "
        "producer=FUN_004B8180 requires owner+0x10 == 0 and owner+0x15 != 0, "
        "calls a pre-emit helper, constructs 0x01D3 and reaches FUN_004E0240. "
        "Success writes owner state.; field_geometry=IPC 24 bytes; application 8 "
        "bytes: explicit zero u32 at +0, with remaining initialization "
        "unresolved.; "
        "client_contract=xivl-client-structs:manifests/symbols.json#BCS-Y-1074; f"
        "raming_contract=xivl-client-structs:docs/search-recruitment-wire-contrac"
        "t.md#outbound-framing; semantic_boundary=Owner-byte permission/GM-rank "
        "meaning and complete operation identity are unproved. No login witness "
        "or completely zero body is added.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation"
        " label, server policy or acceptance; decomp_source=tierd_outbound_scan; "
        "bcsy_ref=BCS-Y-0324; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
        "client_context=State-gated neutral emission; producer=FUN_004B8180 "
        "requires owner+0x10 == 0 and owner+0x15 != 0, calls a pre-emit helper, "
        "constructs 0x01D3 and reaches FUN_004E0240. Success writes owner state.;"
        " field_geometry=IPC 24 bytes; application 8 bytes: explicit zero u32 at "
        "+0, with remaining initialization unresolved.; "
        "client_contract=xivl-client-structs:manifests/symbols.json#BCS-Y-1074; f"
        "raming_contract=xivl-client-structs:docs/search-recruitment-wire-contrac"
        "t.md#outbound-framing; semantic_boundary=Owner-byte permission/GM-rank "
        "meaning and complete operation identity are unproved. The native "
        "construction alone does not establish a zero closing word or login "
        "policy.; confidence_boundary=the native emitter anchor does not confirm "
        "the retained packet name, implementation label, server policy or "
        "acceptance; decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d4",
        "_0x01D4Handler",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B8210 sets stack record `local_8b0 = 0x01D4 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D4, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded Topic submit/update context; "
        "producer=FUN_004B8210 constructs 0x01D4 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: explicit zero u32 at +0 and four"
        " unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0354; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The exact Topic operation and value meaning remain unresolved; "
        "the GM-ticket label is implementation provenance.; confidence_boundary=the native "
        "emitter anchor does not confirm the retained packet name, implementation label, "
        "server policy or acceptance; decomp_source=tierd_outbound_scan; "
        "bcsy_ref=BCS-Y-0324; related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d5",
        "GMSupportTicketPacket",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B82A0 sets stack record `local_8b0 = 0x01D5 "
        "(opcode); local_8ac = 0x898 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D5, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded support desk ticket context; "
        "producer=FUN_004B82A0 constructs 0x01D5 and reaches FUN_004E0240.; "
        "field_geometry=IPC 2200 bytes (0x898); application 2184 bytes (0x888): two leading"
        " dwords, a 32-dword block at +8, and a 512-dword block at +0x88.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0350; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=This is support desk ticket submission, not a mail message, and server ticket policy is unresolved. IPC 2200 is not a 2200-byte application, and the final block is not "
        "513 dwords; the GM-support label is implementation provenance.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01d6",
        "_0x01D6Handler",
        "no_pcap_evidence; | decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "per-opcode binding in operation_opcode_map_outbound.json tierDSweep.bindings "
        "table; evidence=Tier-D emitter 0x004B8370 sets stack record `local_8b0 = 0x01D6 "
        "(opcode); local_8ac = 0x18 (size); [body fields]` then calls "
        "FUN_004E0240(&local_8b0, 0x01D6, 0). Routed through Tier-C wrapper FUN_004E0240 "
        "(BCS-Y-0312) -> Tier-B Zone forwarder FUN_00DAE010 (BCS-Y-0304). Member of the "
        "24-emitter 0x01C3..0x01DF action-system traffic cluster.; likely_role=Map "
        "action-system request (0x01C3-0x01DF cluster: combat/skill/action use; specific "
        "role TBD via pcap correlation)",
        "no_pcap_evidence; client_context=Bounded Call acknowledgement/status context; "
        "producer=FUN_004B8370 constructs 0x01D6 and reaches FUN_004E0240.; "
        "field_geometry=IPC 24 bytes; application 8 bytes: explicit zero u32 at +0 and four"
        " unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0355; "
        "framing_contract=xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing;"
        " semantic_boundary=The complete Call lifecycle and server policy remain "
        "unresolved; the GM-ticket label is implementation provenance.; "
        "confidence_boundary=the native emitter anchor does not confirm the retained packet"
        " name, implementation label, server policy or acceptance; "
        "decomp_source=tierd_outbound_scan; bcsy_ref=BCS-Y-0324; "
        "related_catalog_refs=BCS-Y-0304,BCS-Y-0312",
    ),
    (
        "MapServerbound",
        "0x01db",
        "_0x01DB",
        "client_context=Neutral ItemSearch marketplace context; "
        "producer=FUN_004C73D0 constructs 0x01DB and reaches FUN_004C7150 -> "
        "FUN_004E0240 -> FUN_00DAE010.; field_geometry=IPC 24 bytes; application "
        "8 bytes: explicit zero u32 at +0 and four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0367; f"
        "raming_contract=xivl-client-structs:docs/search-recruitment-wire-contrac"
        "t.md#outbound-framing; semantic_boundary=The detailed ItemSearch "
        "operation remains unresolved. Selected native framing implies a 40-byte "
        "subevent; the retained catalog length 24 has no joined capture witness "
        "and is not validated by this static construction.; "
        "confidence_boundary=the native emitter anchor does not confirm the "
        "retained packet name, implementation label, server policy or acceptance;"
        " decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0327; "
        "related_catalog_refs=BCS-Y-0322",
        "client_context=Neutral ItemSearch marketplace context; "
        "producer=FUN_004C73D0 constructs 0x01DB and reaches FUN_004C7150 -> "
        "FUN_004E0240 -> FUN_00DAE010.; field_geometry=IPC 24 bytes; application "
        "8 bytes: explicit zero u32 at +0 and four unresolved bytes at +4.; "
        "client_contract=xivl-client-structs:manifests/structs.json#BCS-S-0367; f"
        "raming_contract=xivl-client-structs:docs/search-recruitment-wire-contrac"
        "t.md#outbound-framing; semantic_boundary=The detailed ItemSearch "
        "operation remains unresolved. Selected native framing implies a 40-byte "
        "subevent. No retained Map capture witness establishes an observed size.;"
        " confidence_boundary=the native emitter anchor does not confirm the "
        "retained packet name, implementation label, server policy or acceptance;"
        " decomp_source=final_gap_outbound_scan; bcsy_ref=BCS-Y-0327; "
        "related_catalog_refs=BCS-Y-0322",
    ),
    (
        "LobbyServerbound",
        "0x0003",
        "_0x0003Handler",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0290; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0379; "
        "application_extent=16 bytes excluding the 16-byte game-message prefix; "
        "expected_response=0x000d is written only on the successful send path; "
        "field_boundary=sequence u32, account record byte, constant byte 0x11 and service account id; "
        "zero-only spans retain unknown types; semantic_boundary=the account record byte meaning and ordinary roster readiness remain unresolved; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x0004",
        "SelectCharacterPacket",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0293; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0380; "
        "application_extent=24 bytes excluding the 16-byte game-message prefix; "
        "expected_response=0x000f is written only on the successful send path; "
        "field_boundary=sequence u32, selected-character value u32 and selection byte; "
        "zero-only spans retain unknown types; semantic_boundary=selected ID versus "
        "index, selection-byte meaning and normal UI admission remain unresolved; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x0005",
        "SessionPacket",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62",
        "lobby_census_evidence=xivl-captures@458115d9682a76d4540392ba224d30ba17722b1f:studies/lobby-handshake-triage/derived/record-census.md#client-dispatch-correspondence; "
        "login_capture_sha256=28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0286; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0377; "
        "application_extent=144 bytes excluding the 16-byte game-message prefix; "
        "operation_state=2; expected_response=0x000c; field_boundary=sequence u32, "
        "halfwords 0/0x006e/0x1347 and bounded text capacities 64/32/32; zero-only "
        "spans retain unknown types; semantic_boundary=halfword meanings and complete server admission policy remain unresolved; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x0006",
        "_0x0006",
        "decomp_source=lobby_dispatcher_decomp; evidence=LobbyLoginOperation slot 0 "
        "(send state machine) state 3 at VA 0x00da9a84 pushes opcode 6 and payload size "
        "0x1e0. No matching s2c slot1 case in the same Operation, so c2s-only.; "
        "likely_role=Login follow-up / post-auth request",
        "no_pcap_evidence; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0286; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0378; "
        "application_extent=464 bytes excluding the 16-byte game-message prefix; "
        "operation_state=3; expected_response=0x000c; field_boundary=sequence u32, "
        "halfwords 0/0x006e/0x1347 and bounded text capacities 384/32/32; zero-only "
        "spans retain unknown types; semantic_boundary=the narrower operation and "
        "text/halfword meanings remain unresolved; capture_boundary=no captured Lobby "
        "0x0006 length is established; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "no_pcap_evidence",
        "no_pcap_evidence; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0112; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0007; "
        "application_extent=464 bytes excluding the 16-byte game-message prefix; "
        "operation_state=2; expected_response=0x000e; field_boundary=sequence u32, "
        "character fields, name[32], encoded region[400], command-6 byte and "
        "unknown-typed zero spans; semantic_boundary=the client command contract does "
        "not establish server policy or acceptance; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x000f",
        "_0x000FHandler",
        "no_pcap_evidence",
        "no_pcap_evidence; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0112; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0381; "
        "application_extent=144 bytes excluding the 16-byte game-message prefix; "
        "operation_state=1; expected_response=0x0010; field_boundary=sequence u32, "
        "unknown-typed zero span and exact eight-dword plus 24-dword state blocks; "
        "semantic_boundary=copied state blocks do not establish ordinary roster "
        "confirmation or a server-side rename/reserve policy; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance",
    ),
    (
        "LobbyServerbound",
        "0x01f5",
        "_0x01F5",
        "decomp_source=lobby_dispatcher_decomp; evidence=LobbyLoginOperation slot 0 "
        "(send state machine) state 4 pushes opcode 0x1f5 and payload size 0x38. Paired "
        "with a matching s2c receiver: LobbyLoginOperation slot 1 has cmp eax, 0x1f5 "
        "against the inbound opcode. Bidirectional handshake-completion exchange owned "
        "by the same Operation.; likely_role=Handshake completion / acknowledgment "
        "(c2s)",
        "no_pcap_evidence; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0286; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0375; "
        "application_extent=40 bytes excluding the 16-byte game-message prefix; "
        "operation_state=0; expected_response=0x01f5; field_boundary=sequence u32, "
        "login-number i32 and broad identity text[32]; semantic_boundary=the local "
        "request/expected-response relationship does not prove handshake completion or "
        "remote lifecycle policy; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance; "
        "auxiliary_emitter=FUN_004E2850; "
        "auxiliary_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0297; "
        "auxiliary_boundary=FUN_00447260 is a byte-span string constructor, not a Lua "
        "dispatcher; "
        "constructor_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0311",
    ),
    (
        "LobbyServerbound",
        "0x01f6",
        "_0x01F6",
        "decomp_source=class_driven_outbound_scan; bcsy_ref=BCS-Y-0286; "
        "evidence=LobbyLoginOperation::vftable[0] (FUN_00DA9880) step state 4 calls "
        "FUN_00DA2BE0(0x1f6, 0x78, 0) at VA 0x00DA9CE4; expects s2c 0x01F5 response "
        "(`*uStack_b4 = 0x1f5` writeback). Also emitted from auxiliary FrontendAuth "
        "path FUN_004E2850 (BCS-Y-0297) at VA 0x004E29ED. No matching s2c 0x01F6 in "
        "LobbyLoginOperation::vftable[1] (BCS-Y-0287), so c2s-only; response reuses "
        "opcode 0x01F5.; likely_role=Frontend auth NewSession request (c2s)",
        "no_pcap_evidence; "
        "emitter_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0286; "
        "shared_builder=FUN_00DA2BE0; "
        "builder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0296; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0376; "
        "application_extent=104 bytes excluding the 16-byte game-message prefix; "
        "operation_state=4; expected_response=0x01f5; field_boundary=sequence u32, "
        "login-number i32, broad identity text[32] and zone-login text[64]; "
        "semantic_boundary=the client-derived new-session route does not establish "
        "remote lifecycle policy or successful delivery; "
        "operation_boundary=xivl-client-structs:docs/login-state-boundaries.md#native-owners-and-readers; "
        "client_only=static construction and expected-response fields do not establish "
        "server behavior, delivery or client acceptance; "
        "auxiliary_emitter=FUN_004E2850; "
        "auxiliary_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0297; "
        "auxiliary_boundary=FUN_00447260 is a byte-span string constructor, not a Lua "
        "dispatcher; "
        "constructor_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0311; "
        "receive_dispatch_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0287",
    ),
    (
        "WorldServerbound",
        "0x012c",
        "_0x012C",
        "decomp_source=tierc_outbound_scan; bcsy_ref=BCS-Y-0315; evidence=FUN_004DF9A0 "
        "(Chat login-callback emitter) DAT_0132FB98==1 branch emits opcode 0x012C size "
        "0x18 via FUN_00DB3E30 (BCS-Y-0306, Chat generic forwarder). Two-state retry "
        "pattern: first call emits 0x0002 (state=0), second emits 0x012C (state=1), "
        "incrementing the global on successful send.; likely_role=Chat channel login "
        "step 2 (post-handshake auth follow-up, c2s)",
        "no_pcap_evidence; bcsy_ref=BCS-Y-0315; producer=FUN_004DF9A0 global "
        "DAT_0132FB98==1 branch supplies record value 0x012c and size 0x18 through Chat "
        "forwarder FUN_00DB3E30; header_binding=Chat constructor FUN_00E40A60 stores "
        "the value at builder+0x1c and slot2 FUN_00E409E0 writes its low16 to "
        "game-header+2 with tag 0x0014; header_value_8=literal u32 10; "
        "hook_boundary=the inspected accessor and finalization hooks preserve the "
        "constructed header, while buffer replacement and transmission were not "
        "reproduced; "
        "application_contract=xivl-client-structs:manifests/structs.json#BCS-S-0374; "
        "application_extent=8 bytes; fields=leading u32 1 and closing four bytes with "
        "no documented writer; framing=24-byte game message and statically implied "
        "40-byte subpacket; capture_boundary=no Chat-lane specimen or observed "
        "subpacket length is established; sequence_boundary=the global increments only "
        "when the forwarder returns success, not proof of an accepted server response; "
        "semantic_boundary=the narrower operation, closing-word initialization, remote "
        "lifecycle and client acceptance remain unresolved; naming=placeholder "
        "retained; "
        "header_binding_evidence=xivl-decomp:docs/net/chat-outbound-header.md; "
        "forwarder_evidence=xivl-client-structs:manifests/symbols.json#BCS-Y-0306",
    ),
    (
        "WorldServerbound",
        "0x00c8",
        "TellChatMessagePacket",
        "decomp_source=retail_chat_wire_trace; bcsy_ref=BCS-Y-0331 + BCS-Y-0316; FUN_004DF810 rejects "
        "an empty target but does not reject an empty message, and bounds target/message through "
        "FUN_00447BC0 before FUN_004E3750 writes opcode 0x00c8, builder-record size 0x230, target[32] "
        "at record +0x18, and message[512] at record +0x38; FUN_00DB3E30 forwards it on the World Chat "
        "lane; derived subpacket size 0x240 and application size 0x228 with opaque[8] at +0x00, "
        "target[32] at +0x08, and message[512] at +0x28; no retail tell capture; server recipient "
        "selection, presence, echo, offline behavior, and cross-zone behavior remain unknown; "
        "client_semantics_evidence=data/client_opcode_semantics.json#c2s-00c8; dependency_status=closed",
        "decomp_source=retail_chat_wire_trace; bcsy_ref=BCS-Y-0331 + BCS-Y-0316; FUN_004DF810 rejects "
        "an empty target but does not reject an empty message, and bounds target/message through "
        "FUN_00447BC0 before FUN_004E3750 writes opcode 0x00c8, builder-record size 0x230, target[32] "
        "at record +0x18, and message[512] at record +0x38; FUN_00DB3E30 forwards it on the World Chat "
        "lane; static game-message size 0x230, application size 0x220 and subpacket size 0x240; "
        "target[32] at application +0x00 and message[512] at +0x20; FUN_00DB3E30 copies record +0x18 "
        "to game-message +0x10 for declared size minus 0x10, so the legacy 0x228-byte span includes "
        "eight header bytes; no retail tell capture; server recipient selection, presence, echo, "
        "offline behavior, and cross-zone behavior remain unknown; "
        "framing_evidence=xivl-decomp@163d0b1117ff1322018fe3ea0cde025f689a4764:docs/net/stream-pump-and-state.md#additional-state-and-object-paths; "
        "client_semantics_evidence=data/client_opcode_semantics.json#c2s-00c8; "
        "dependency_status=closed",
    ),
    (
        "WorldClientbound",
        "0x00c8",
        "TellChatMessagePacket",
        "Retail jump table at VA 0x004D8F58 routes 0x00c8 to case VA 0x004D8D6C. The parser consumes "
        "display-name[32] at application +0x08 and message[512] at +0x28 after opaque[8], then "
        "displays type 3. The consumed application span is 0x228, but the complete clientbound extent "
        "has no retained capture and is not independently established. The packet supplies the "
        "displayed name and message; whether that name is authoritative sender identity and all server "
        "recipient, presence, echo, offline, and cross-zone behavior remain unknown.",
        "Retail jump table at VA 0x004D8F58 routes 0x00c8 to case VA 0x004D8D6C. The parser constructs "
        "display-name and message strings from game-message +0x10 and +0x30, respectively application "
        "+0x00 and +0x20, then displays type 3. The tell copy path uses length -1 and scans until NUL; "
        "fixed 32-byte/512-byte read bounds, short-packet safety and the complete clientbound extent "
        "are not established. There is no retained tell capture. The packet supplies the displayed "
        "name and message; whether that name is authoritative sender identity and all server "
        "recipient, presence, echo, offline, and cross-zone behavior remain unknown. "
        "consumer_evidence=xivl-decomp@163d0b1117ff1322018fe3ea0cde025f689a4764:docs/net/payload-c8-cb-consumer.md#direct-branches-at-0x004d8d10; copy_boundary=xivl-decomp:docs/net/wire-protocol.md#world-chat-selected-group-route",
    ),
]

BOUNDS_PAGE = "xivl-decomp:docs/net/opcode-handling-bounds.md"

# (bucket, opcode, name, token) appended once to the existing notes.
NOTE_TOKEN_APPENDS = [
    (
        "LobbyClientbound",
        "0x0010",
        "_0x0010",
        f"static_consumer_boundary=dispatcher slot is a DummyCallback no-op stub, "
        f"real consumer FUN_00DAAC30 CharaMakeOperation; evidence={BOUNDS_PAGE}; "
        f"evidence_tier=STATIC",
    ),
    (
        "LobbyClientbound",
        "0x0017",
        "RetainerListPacket",
        f"static_consumer_boundary=two consumers found, ServiceLoginOperation and "
        f"CharaMakeOperation; evidence={BOUNDS_PAGE}; evidence_tier=STATIC",
    ),
    (
        "LobbyClientbound",
        "0x01f5",
        "_0x01F5",
        f"static_consumer_boundary=login reply consumers FUN_00DA9EC0 and FUN_004E2850 "
        f"(cmp word [edi+2],1F5h at 0x004e2bde) with lobby identity INFERRED; "
        f"evidence={BOUNDS_PAGE}; evidence_tier=STATIC",
    ),
]
for _op in (
    "0x00d2 0x012c 0x0147 0x0171 0x0172 0x0173 0x0174 0x018c 0x01c2 0x01f4 0x01f5 0x01f6"
).split():
    NOTE_TOKEN_APPENDS.append(
        (
            "MapClientbound",
            _op,
            f"_0x{int(_op, 16):04X}",
            f"static_slot_only=dispatcher slot in FUN_00DBFD10 and no consumer found in "
            f"FUN_004DC690 or FUN_004CE190 (lower bound from static references); "
            f"evidence={BOUNDS_PAGE}; evidence_tier=STATIC",
        )
    )

UNSUPPORTED_IMPLEMENTATION_OVERRIDES = [
    ("WorldMapBackend", "0x1000", "SessionBeginConfirmPacket"),
    ("WorldMapBackend", "0x1000", "SessionBeginPacket"),
    ("WorldMapBackend", "0x1001", "SessionEndConfirmPacket"),
    ("WorldMapBackend", "0x1001", "SessionEndPacket"),
    ("WorldMapBackend", "0x1002", "WorldRequestZoneChangePacket"),
    ("WorldMapBackend", "0x1003", "MapDrainPendingSendsPacket"),
    ("WorldMapBackend", "0x100a", "ErrorPacket"),
    ("WorldMapBackend", "0x1020", "PartyModifyPacket"),
    ("WorldMapBackend", "0x1020", "PartySyncPacket"),
    ("WorldMapBackend", "0x1021", "PartyLeavePacket"),
    ("WorldMapBackend", "0x1022", "PartyInvitePacket"),
    ("WorldMapBackend", "0x1023", "GroupInviteResultPacket"),
    ("WorldMapBackend", "0x1025", "CreateLinkshellPacket"),
    ("WorldMapBackend", "0x1025", "LinkshellResultPacket"),
    ("WorldMapBackend", "0x1026", "ModifyLinkshellPacket"),
    ("WorldMapBackend", "0x1027", "DeleteLinkshellPacket"),
    ("WorldMapBackend", "0x1028", "LinkshellChangePacket"),
    ("WorldMapBackend", "0x1029", "LinkshellInvitePacket"),
    ("WorldMapBackend", "0x1030", "LinkshellInviteCancelPacket"),
    ("WorldMapBackend", "0x1031", "LinkshellLeavePacket"),
    ("WorldMapBackend", "0x1032", "LinkshellRankChangePacket"),
    ("MapClientbound", "0x01fd", "_0x01FD"),
]

REVERIFY_OVERRIDES = [
    ("WorldMapBackend", "0x1010", "_0x1010"),
    ("WorldMapBackend", "0x1011", "_0x1011"),
    ("WorldMapBackend", "0x1fff", "_0x1FFF"),
]


# Name overrides require the prior name and accept the corrected name for idempotent reruns.
NAME_OVERRIDES = [
    (
        "MapClientbound",
        "0x00e1",
        "ActorDoEmotePacket",
        "_0x00E1",
        None,
    ),
    (
        "MapClientbound",
        "0x0196",
        "SetSpecialEventWorkPacket",
        "SetSpecialEventWorkPacket",
        None,
    ),
    (
        "MapClientbound",
        "0x018a",
        "_0x018A",
        "_0x018A",
        None,
    ),
    (
        "MapClientbound",
        "0x0147",
        "InventorySetEndPacket",
        "_0x0147",
        None,
    ),
    (
        "MapClientbound",
        "0x0193",
        "_0x0193",
        "_0x0193",
        None,
    ),
    (
        "MapClientbound",
        "0x018f",
        "_0x018F",
        "_0x018F",
        None,
    ),
    (
        "MapClientbound",
        "0x0191",
        "_0x0191",
        "_0x0191",
        None,
    ),
    (
        "MapClientbound",
        "0x0190",
        "_0x0190",
        "_0x0190",
        None,
    ),
    (
        "MapClientbound",
        "0x018b",
        "_0x018B",
        "SetGroupLayoutIDPacket",
        None,
    ),
    (
        "MapClientbound",
        "0x0187",
        "_0x0187",
        "SetOccupancyGroupPacket",
        None,
    ),
    (
        "MapClientbound",
        "0x018d",
        "_0x018D",
        "_0x018D",
        None,
    ),
    (
        "MapClientbound",
        "0x01cb",
        "SendBlacklistPacket",
        "_0x01CB",
        None,
    ),
    (
        "MapServerbound",
        "0x00ce",
        "_0x00CEHandler",
        "_0x00CEHandler",
        None,
    ),
    (
        "MapServerbound",
        "0x012f",
        "ActorWorkUpdatePacket",
        "WorkStateUpdatePacket",
        None,
    ),
    (
        "MapServerbound",
        "0x0133",
        "GroupCreatedPacket",
        "GroupWorkUpdatePacket",
        "MapClientOpcode::GroupWorkUpdate",
    ),
    (
        "WorldServerbound",
        "0x0133",
        "GroupCreatedPacket",
        "GroupWorkUpdatePacket",
        "MapClientOpcode::GroupWorkUpdate",
    ),
    (
        "MapServerbound",
        "0x0135",
        "BindingSubscribeRequestPacket",
        "AchievementRateRequestPacket",
        None,
    ),
]

# Managed aliases must not bypass the original-name checks in NAME_OVERRIDES.
NAME_OVERRIDE_PRIOR_ALIASES = {
    ("MapClientbound", "0x0147", "_0x0147"): ("InventorySetEndPacket",),
    ("MapClientbound", "0x018b", "SetGroupLayoutIDPacket"): ("SetGroupLayoutIdPacket",),
    ("MapServerbound", "0x012f", "WorkStateUpdatePacket"): (
        "ParameterDataRequestPacket",
    ),
    ("MapServerbound", "0x0135", "AchievementRateRequestPacket"): (
        "AchievementProgressRequestPacket",
    ),
}

CONFIDENCE_OVERRIDES = [
    ("MapClientbound", "0x0147", "_0x0147", "implemented", "pcap_observed"),
    ("MapServerbound", "0x0002", "_0x0002Handler", "implemented", "decomp_routed"),
    (
        "LobbyServerbound",
        "0x0003",
        "_0x0003Handler",
        "implemented",
        "decomp_routed",
    ),
    (
        "LobbyServerbound",
        "0x0004",
        "SelectCharacterPacket",
        "implemented",
        "decomp_routed",
    ),
    (
        "LobbyServerbound",
        "0x0005",
        "SessionPacket",
        "implemented",
        "decomp_routed",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "implemented",
        "decomp_routed",
    ),
    (
        "LobbyServerbound",
        "0x000f",
        "_0x000FHandler",
        "implemented",
        "decomp_routed",
    ),
]

DECOMP_ANCHOR_OVERRIDES = [
    ("MapServerbound", "0x0002", "_0x0002Handler", "FUN_004E3910"),
    ("MapServerbound", "0x0007", "ZoneInCompletePacket", "FUN_00586F40"),
    ("MapServerbound", "0x00ca", "UpdatePlayerPositionPacket", "FUN_00589030"),
    ("MapServerbound", "0x00cc", "LockTargetPacket", "FUN_00561BB0"),
    ("MapServerbound", "0x00cd", "SetTargetPacket", "FUN_0075EB30"),
    ("MapServerbound", "0x0130", "UpdateGroupPacket", "FUN_0075E8D0"),
    ("MapServerbound", "0x01c3", "StartRecruitingRequestPacket", "FUN_004B7A20"),
    ("MapServerbound", "0x01c4", "_0x01C4Handler", "FUN_004B7AD0"),
    ("MapServerbound", "0x01c5", "_0x01C5Handler", "FUN_004B7990"),
    ("MapServerbound", "0x01c8", "RecruitmentDetailsRequestPacket", "FUN_004B7B60"),
    ("MapServerbound", "0x01d0", "FaqListRequestPacket", "FUN_004B7F90"),
    ("MapServerbound", "0x01d1", "FaqBodyRequestPacket", "FUN_004B8030"),
    ("MapServerbound", "0x01d2", "GMTicketIssuesRequestPacket", "FUN_004B80E0"),
    ("MapServerbound", "0x01d3", "_0x01D3Handler", "FUN_004B8180"),
    ("MapServerbound", "0x01d4", "_0x01D4Handler", "FUN_004B8210"),
    ("MapServerbound", "0x01d5", "GMSupportTicketPacket", "FUN_004B82A0"),
    ("MapServerbound", "0x01d6", "_0x01D6Handler", "FUN_004B8370"),
    ("MapServerbound", "0x01db", "_0x01DB", "FUN_004C73D0"),
    ("MapServerbound", "0x0001", "PingPacket", "FUN_004E20A0"),
    ("MapServerbound", "0x0004", "_0x0004", "FUN_004E20A0"),
    ("MapClientbound", "0x00e1", "_0x00E1", "FUN_0058C690"),
    ("MapClientbound", "0x0144", "SetActorSubStatePacket", "FUN_008A32C0"),
    ("MapClientbound", "0x0179", "SetActorStatusAllPacket", "FUN_008A3630"),
    ("MapServerbound", "0x00ce", "_0x00CEHandler", "FUN_00763DC0"),
    ("MapClientbound", "0x01cb", "_0x01CB", "FUN_00DB8FA0"),
    (
        "LobbyServerbound",
        "0x0003",
        "_0x0003Handler",
        "FUN_00DAA070",
    ),
    (
        "LobbyServerbound",
        "0x0004",
        "SelectCharacterPacket",
        "FUN_00DAA740",
    ),
    (
        "LobbyServerbound",
        "0x0005",
        "SessionPacket",
        "FUN_00DA9880",
    ),
    (
        "LobbyServerbound",
        "0x0006",
        "_0x0006",
        "FUN_00DA9880",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "FUN_00DAA190",
    ),
    (
        "LobbyServerbound",
        "0x000f",
        "_0x000FHandler",
        "FUN_00DAA190",
    ),
    (
        "LobbyServerbound",
        "0x01f5",
        "_0x01F5",
        "FUN_00DA9880",
    ),
    (
        "LobbyServerbound",
        "0x01f6",
        "_0x01F6",
        "FUN_00DA9880",
    ),
    (
        "WorldServerbound",
        "0x012c",
        "_0x012C",
        "FUN_004DF9A0",
    ),
]


ZONE_DUMMY_CLUSTER_PRIOR = {
    "0x01c3": ("StartRecruitingResponse", "MapServerOpcode::StartRecruitingResponse"),
    "0x01c4": ("EndRecruitmentPacket", "MapServerOpcode::EndRecruitment"),
    "0x01c5": ("RecruiterStatePacket", "MapServerOpcode::RecruiterState"),
    "0x01c6": (None, None),
    "0x01c7": (None, None),
    "0x01c8": (
        "CurrentRecruitmentDetailsPacket",
        "MapServerOpcode::CurrentRecruitmentDetails",
    ),
    "0x01c9": ("BlacklistAddedPacket", "MapServerOpcode::BlacklistAdded"),
    "0x01ca": ("BlacklistRemovedPacket", "MapServerOpcode::BlacklistRemoved"),
    "0x01cb": ("SendBlacklistPacket", "MapServerOpcode::SendBlacklist"),
    "0x01cc": ("FriendlistAddedPacket", "MapServerOpcode::FriendlistAdded"),
    "0x01cd": ("FriendlistRemovedPacket", "MapServerOpcode::FriendlistRemoved"),
    "0x01ce": ("SendFriendlistPacket", "MapServerOpcode::SendFriendlist"),
    "0x01cf": ("FriendStatusPacket", "MapServerOpcode::FriendStatus"),
    "0x01d0": ("FaqListResponsePacket", "MapServerOpcode::FaqListResponse"),
    "0x01d1": ("FaqBodyResponsePacket", "MapServerOpcode::FaqBodyResponse"),
    "0x01d2": ("IssueListResponsePacket", "MapServerOpcode::IssueListResponse"),
    "0x01d3": ("StartGMTicketPacket", "MapServerOpcode::StartGMTicket"),
    "0x01d4": ("GMTicketPacket", "MapServerOpcode::GMTicket"),
    "0x01d5": ("GMTicketSentResponsePacket", "MapServerOpcode::GMTicketSentResponse"),
    "0x01d6": ("EndGMTicketPacket", "MapServerOpcode::EndGMTicket"),
    "0x01d7": (
        "ItemSearchResultsBeginPacket",
        "MapServerOpcode::ItemSearchResultsBegin",
    ),
    "0x01d8": ("ItemSearchResultsBodyPacket", "MapServerOpcode::ItemSearchResultsBody"),
    "0x01d9": ("ItemSearchResultsEndPacket", "MapServerOpcode::ItemSearchResultsEnd"),
    "0x01da": ("RetainerResultEndPacket", "MapServerOpcode::RetainerResultEnd"),
    "0x01db": ("RetainerResultBodyPacket", "MapServerOpcode::RetainerResultBody"),
    "0x01dc": ("RetainerResultUpdatePacket", "MapServerOpcode::RetainerResultUpdate"),
    "0x01dd": ("RetainerSearchHistoryPacket", "MapServerOpcode::RetainerSearchHistory"),
    "0x01de": (None, None),
    "0x01df": (
        "PlayerSearchInfoResultPacket",
        "MapServerOpcode::PlayerSearchInfoResult",
    ),
}

SLOT_PAGE_COMMIT = "af0f80ccaa24d5f63bd8d1fd069699626662c978"
_RECRUIT_PAGE = "recruitment-request-reply-contract.md#one-operation-word"
_ITEM_LIST_PAGE = "item-search-exchange.md#item-list-replies-0x01d7-0x01d8-0x01d9"
_PRICE_VIEW_PAGE = "item-search-exchange.md#price-view-replies-0x01da-0x01db-0x01dc"
# opcode: (application consumer VA, xivl-decomp docs/net page that names it)
ZONE_DUMMY_APPLICATION_CONSUMERS = {
    0x01C3: ("0x004C9B20", _RECRUIT_PAGE),
    0x01C4: ("0x004C9B70", _RECRUIT_PAGE),
    0x01C5: ("0x004B5EF0", _RECRUIT_PAGE),
    0x01C6: ("0x004C9D60", _RECRUIT_PAGE),
    0x01C7: ("0x004B5F50", _RECRUIT_PAGE),
    0x01C8: ("0x004C9BB0", _RECRUIT_PAGE),
    0x01D7: ("0x004EEAF0", _ITEM_LIST_PAGE),
    0x01D8: ("0x00525DD0", _ITEM_LIST_PAGE),
    0x01D9: ("0x00527EE0", _ITEM_LIST_PAGE),
    0x01DA: ("0x004F11C0", _PRICE_VIEW_PAGE),
    0x01DB: ("0x004F1210", _PRICE_VIEW_PAGE),
    0x01DC: ("0x00526060", _PRICE_VIEW_PAGE),
    0x01DD: (
        "0x004B62C0",
        "item-search-exchange.md#history-0x01da-request-and-0x01dd-reply",
    ),
    0x01DE: ("0x004D0DA0", "item-search-exchange.md#0x01db-request-and-0x01de-reply"),
}


# Pcap joins use (direction, opcode) only; PCAP_AMBIGUOUS marks shared services.
PCAP_AMBIGUOUS_SERVICES = "world,map"
PCAP_AMBIGUOUS = [
    ("WorldClientbound", "0x017a", "SynchGroupWorkValuesPacket"),
    ("MapClientbound", "0x017a", "SynchGroupWorkValuesPacket"),
    ("WorldClientbound", "0x017c", "GroupHeaderPacket"),
    ("MapClientbound", "0x017c", "GroupHeaderPacket"),
    ("WorldClientbound", "0x017d", "GroupMembersBeginPacket"),
    ("MapClientbound", "0x017d", "GroupMembersBeginPacket"),
    ("WorldClientbound", "0x017e", "GroupMembersEndPacket"),
    ("MapClientbound", "0x017e", "GroupMembersEndPacket"),
    ("WorldClientbound", "0x017f", "GroupMembersX08Packet"),
    ("MapClientbound", "0x017f", "GroupMembersX08Packet"),
    ("WorldServerbound", "0x0133", "GroupWorkUpdatePacket"),
    ("MapServerbound", "0x0133", "GroupWorkUpdatePacket"),
]
LOGIN_CAPTURE = "login.pcapng"
LOGIN_CAPTURE_SHA256 = (
    "28e06b54fe559870031f077f8549b9244caafa7e5177dbca08a7feae6c2b1b62"
)
LOGIN_LANE_EVIDENCE = "xivl-captures:derived/lane_observations.json"
LOGIN_OBSERVATION_EVIDENCE = "xivl-captures:derived/observations.json"
LOGIN_PREZONE_ATTRIBUTIONS = [
    ("MapServerbound", "0x0002", "_0x0002Handler", "c2s", 56),
    ("MapServerbound", "0x01d3", "_0x01D3Handler", "c2s", 40),
    ("MapServerbound", "0x0133", "GroupWorkUpdatePacket", "c2s", 72),
    ("MapServerbound", "0x0006", "LangaugeCodePacket", "c2s", 40),
    ("MapServerbound", "0x01cb", "_0x01CBHandler", "c2s", 40),
    ("MapServerbound", "0x01ce", "_0x01CEHandler", "c2s", 40),
    ("MapClientbound", "0x0001", "PongPacket", "s2c", 64),
    ("MapClientbound", "0x017a", "SynchGroupWorkValuesPacket", "s2c", 176),
    ("MapClientbound", "0x000c", "SetMusicPacket", "s2c", 40),
    ("MapClientbound", "0x017c", "GroupHeaderPacket", "s2c", 152),
    ("MapClientbound", "0x017d", "GroupMembersBeginPacket", "s2c", 64),
    ("MapClientbound", "0x017e", "GroupMembersEndPacket", "s2c", 56),
    ("MapClientbound", "0x0010", "SetDalamudPacket", "s2c", 40),
    ("MapClientbound", "0x000f", "_0xFPacket", "s2c", 56),
    ("MapClientbound", "0x017f", "GroupMembersX08Packet", "s2c", 440),
    ("MapClientbound", "0x0002", "_0x02Packet", "s2c", 48),
    ("MapClientbound", "0x0003", "SendMessagePacket", "s2c", 584),
    ("MapClientbound", "0x018a", "_0x018A", "s2c", 136),
    ("MapClientbound", "0x0189", "CreateNamedGroupMultiple", "s2c", 552),
    ("MapClientbound", "0x0134", "SetActorStatePacket", "s2c", 40),
    ("MapClientbound", "0x019d", "SetPlayerTitlePacket", "s2c", 40),
    ("MapClientbound", "0x01cb", "_0x01CB", "s2c", 680),
    ("MapClientbound", "0x01ce", "_0x01CE", "s2c", 840),
]
LOBBY_CENSUS_COMMIT = "458115d9682a76d4540392ba224d30ba17722b1f"
LOGIN_LAYOUT_COMMIT = "526954241b592aefec1d57f3697796114466753c"
UNWITNESSED_LENGTHS = [
    ("WorldServerbound", 0x00C8, "TellChatMessagePacket", 576),
    ("MapServerbound", 0x0004, "_0x0004", 24),
    ("MapServerbound", 0x01D7, "_0x01D7", 24),
    ("MapServerbound", 0x01D8, "_0x01D8", 40),
    ("MapServerbound", 0x01D9, "_0x01D9", 32),
    ("MapServerbound", 0x01DA, "_0x01DA", 32),
    ("MapServerbound", 0x0130, "UpdateGroupPacket", 32),
    ("MapServerbound", 0x01DB, "_0x01DB", 24),
    ("MapServerbound", 0x00D0, "_0x00d0", 272),
    ("MapServerbound", 0x0132, "ItemWorkUpdatePacket", 24),
]
LOBBY_CENSUS_EVIDENCE = (
    f"xivl-captures@{LOBBY_CENSUS_COMMIT}:"
    "studies/lobby-handshake-triage/derived/record-census.md"
    "#client-dispatch-correspondence"
)
LOBBY_CENSUS_ATTRIBUTIONS = [
    ("LobbyServerbound", "0x0003", "_0x0003Handler", 48),
    ("LobbyServerbound", "0x0004", "SelectCharacterPacket", 56),
    ("LobbyServerbound", "0x0005", "SessionPacket", 176),
    ("LobbyClientbound", "0x000c", "AccountListPacket", 624),
    ("LobbyClientbound", "0x000d", "CharacterListPacket", 976),
    ("LobbyClientbound", "0x000f", "SelectCharacterConfirmPacket", 184),
    ("LobbyClientbound", "0x0015", "WorldListPacket", 528),
    ("LobbyClientbound", "0x0016", "ImportListPacket", 528),
    ("LobbyClientbound", "0x0017", "RetainerListPacket", 496),
]

LANE_MOVES = {
    "0x0007": ("DeleteAllActorsPacket", 12),
    "0x0008": ("_0x0008", 19),
    "0x0143": ("DeleteGroupPacket", 12),
    "0x018a": ("_0x018A", 1),
}
LANE_UNRESOLVED = {"0x0188"}


CLIENT_SEMANTICS_SPECIAL_NOTES = {
    "s2c-0144": (
        "retail_client_analysis=the 8-byte application retains structural byte "
        "labels; FUN_00588C50 stores application +0 u32 W at CharaElement+0xF8; "
        "border=(W >> 20) & 15 through FUN_00575280 and ActorImpl +0x158 to "
        "FUN_0075A9A0->FUN_008A32C0->FUN_006EECB0 and CharaSubStatStorage+0x18; "
        "separate_mode=application +4 u8 through FUN_00575290 and ActorImpl +0x15C "
        "to FUN_0075AA20->FUN_008A3310->FUN_007084E0; callback=_onChangeSubStatMode "
        "only for changed mode bytes, with border-only changes excluded by that "
        "equality gate; scene_packing=stored W u32,zero-extended mode u16,motionPack "
        "u16 at local +0,+4,+6; application +5 is not the mode word high byte; "
        "scene_route=selector 0x3B becomes queued command 0x50 keyed by the element, "
        "then actor dispatch restores 0x3B with unchanged payload/length; when the "
        "key resolves to CharaActor and admission passes, FUN_00662D30 case "
        "0x006638A4 reads Scene +4 u16 for type-3 state; presentation_boundary=real "
        "substatus-kick drain,model metadata and resource root remain separate "
        "gates; chant_boundary=packed actor W and 0x0179 status-row words are "
        "distinct, and the historical chantId label does not establish a chant enum; "
        "route_evidence=docs/s2c-0144-state-route.md; observed=60 retained 40-byte "
        "subpackets with 8 application bytes; client_only=no state-value "
        "names,server behavior,causal packet ordering or rendered result follows; "
        "drain_boundary=a word received after first publication is queued until a "
        "result drain reaches its serial, and an unchanged word applies nothing; "
        "part_reaction=rows of 0x0139..0x013c request break (effectId bits 19..20 "
        "value 1) or recovery (value 2) for the lane in bits 21..23 (part minus 1), "
        "acted on only by the per-frame damage drain route; "
        "drain_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/part-break-drain-gates.md; "
        "evidence_tier=STATIC"
    ),
    "s2c-0179": (
        "retail_client_analysis=the 40-byte application payload is u16 statusIds[20]; "
        "FUN_008A3350 maps nonzero identifiers to client status-data lookup keys and retains "
        "the status handle at receiver +0x0c, cached object at +0x10, producer slot at +0x14 "
        "and done flag at +0x15; receiver_lifecycle=slot 2 resolves and caches a StatusBase "
        "object and checks its associated class-binding entry validity through FUN_00CC72A0; "
        "registry-miss exits leave done clear without reaching the updater; "
        "FUN_008A3630 passes the cached object and slot through FUN_007084B0 to FUN_00707D60; "
        "zero_id=lookup is bypassed, the empty sentinel handle is retained and done is set, "
        "with the null cached object clearing the slot when the owner resolves; "
        "storage=FUN_00707D60 replaces one full u32 status reference and "
        "_onChangeSubStatStatus receives one-based slot plus whole new and old references; "
        "chant_reader=FUN_006F9EC0 kind 1 selects bits 12..15 with >> 12 & 0xf, kind 2 "
        "selects bits 8..11 with >> 8 & 0xf, and zero or unsupported kinds return nil; "
        "overlap=FUN_006F9F70 also reads bits 8..11,14..15,12..13 as an object descriptor; "
        "naming=the two nibble domains remain numeric because no table or branch maps values "
        "1..15 to stable semantic nouns; observed=55 retained 72-byte subpackets with 40 "
        "application bytes and only one nonzero retained status identifier, 0x5adf in slot 0; "
        "supported_join=0x5adf resolves to row 223263 and static actor id/status word "
        "0x0003681f, yielding kind 1 = 6 and kind 2 = 8; Resting names the whole status row, "
        "not either nibble; client_only=lookup, storage, and reader projections do not "
        "establish encounter or mode semantics, server behavior, status causality or packet ordering"
    ),
    "s2c-00e1": (
        "retail_client_analysis=FUN_004DC690 case 12 resolves the packet actor through "
        "FUN_004D9910 and calls CharaElement slot 9 FUN_0058CCA0; case 0x00E1 at "
        "VA 0x0058D020 reads application u32 +0, u32 +4, and u16 +8 before calling "
        "FUN_0058C690; wire_application=effect-or-action selector u32 at +0, target actor "
        "u32 at +4, staged control u16 at +8, and six unread trailing bytes; "
        "staging=resolved actor becomes source, packet +4 becomes target, packet +0 becomes "
        "effect-or-action value, row count is fixed to one, and FUN_00585800 derives the "
        "record+0x04 visual/action type; producer_difference=0x00E0 calls FUN_0058C690 "
        "with the same packet selector and target but forces control zero, while 0x00DA "
        "forces both source and target to the resolved actor and forces control zero; "
        "retained_fields=record+0x04 "
        "visual/action type,+0x0c source,+0x10 effect-or-action,+0x30 row count,+0x32 "
        "control,+0x38 first target; producer_identity=wire opcode is dropped, so an 0x00E1 "
        "record with zero control cannot be distinguished from a matching 0x00E0 record, "
        "and a matching self-target zero-control record cannot be distinguished from 0x00DA; "
        "presentation=FUN_005901D0 queue -> FUN_0058DA10 -> Scene op 4 -> FUN_00662D30 "
        "case 4 -> FUN_00846080 -> FUN_00845E80 CharaActionQue insertion; observed=3 "
        "retained 48-byte subpackets across 3 captures with 16 application bytes and a zero "
        "six-byte tail; naming=placeholder retained because the generic action-family route "
        "does not establish an emote operation and capture filenames are not semantic proof; "
        "prior_label=ActorDoEmotePacket / MapServerOpcode::ActorDoEmote; conflict=imported "
        "packet noun and implementation anchor are unsupported by retail client semantics; "
        "client_only=queue and presentation routing do not establish server behavior"
    ),
    "s2c-017c": (
        "retail_client_analysis=FUN_00576250 routes the Group header and the client "
        "layout reads positional u32 groupTypeId at application offset 0x30; "
        "application_payload=0x78 bytes; observed_subpacket=0x98 bytes; "
        "observed_groupTypeId=10001 x14,10002 x265,30001 x65,30006 x4,50001 x2,80001 "
        "x11 across 361 headers; 30001_scope=65/65 party_battle_leve.pcapng; "
        "field_semantics=positional observation only, no group-kind mapping; "
        "client_evidence=BCS-Y-0564,xivl-client-structs:manifests/director_group_wire_identity.json#layouts.0x017C; "
        "capture_evidence=xivl-captures:studies/director-wire-identity/derived/accounting.json#group_type_candidate_distribution; "
        "client_only=layout and observed values do not establish server behavior; "
        "pcap_service_ambiguous=world,map; occupancy_pair=application +0x38 dwords "
        "are stored at group record +0x68 and +0x6c, and a resent header of a held "
        "group replaces them, zero included; member_count=u16 at application +0x74 "
        "is the entry count required for readiness; "
        "occupancy_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/group-occupancy-apply.md; "
        "evidence_tier=STATIC; "
        "member_count_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/content-group-member-rows.md"
        "; apply_layout=u32 request key word at application +0x00 and u64 key value "
        "at +0x08, u32 change kind at +0x10, u64 reference values at +0x18 and +0x20,"
        " u64 group id at +0x28, group name id at +0x40 and NUL-ended name at +0x44; "
        "request_key=all 96 bits of +0x08 and +0x00 match later member and end "
        "packets; incomplete_input=entries that never reach the member count hold the"
        " front of the group request queue; "
        "consumer_evidence=xivl-decomp@b460aa45c8c2fdfea73f8088438752d2dfb0d46b:docs/net/group-store-transaction.md;"
        " evidence_tier=STATIC"
    ),
    "s2c-017f": (
        "retail_client_analysis=FUN_005762E0 routes the eight-entry Group member update; "
        "application_payload=0x198 bytes; observed_subpacket=0x1b8 bytes; "
        "member_layout=eight 0x30-byte records at application offset 0x10; "
        "memberCount=u32 at application offset 0x190 with observed values 1 x12 and 2 x15; "
        "client_evidence=xivl-client-structs:manifests/director_group_wire_identity.json#layouts.0x017F; "
        "capture_evidence=xivl-captures:studies/director-wire-identity/derived/group-members.csv#opcode=0x017F; "
        "client_only=layout and observed values do not establish server behavior; "
        "pcap_service_ambiguous=world,map"
        "; row_fields=u32 actor id at row +0x00, name id at +0x04, layout id at "
        "+0x08, u8 flag at +0x0d and name at +0x0e; count_boundary=the client sign "
        "extends the byte at application +0x190 and does not clamp it to 8; "
        "consumer_evidence=xivl-decomp@b460aa45c8c2fdfea73f8088438752d2dfb0d46b:docs/net/group-store-transaction.md;"
        " evidence_tier=STATIC"
    ),
    "s2c-0183": (
        "retail_client_analysis=FUN_00576320 routes the compact content-member "
        "update; application_payload=0x78 bytes; observed_subpacket=0x98 bytes; "
        "member_layout=eight 0x0c-byte records at application offset 0x10; "
        "memberCount=low byte at application offset 0x70; "
        "client_evidence=xivl-client-structs:manifests/director_group_wire_identity.json#layouts.0x0183; "
        "capture_evidence=xivl-captures:studies/director-wire-identity/derived/group-members.csv#opcode=0x0183; "
        "client_only=layout and observed values do not establish server behavior; "
        "row_layout=u32 member actor id at +0x00, u32 layout id at +0x04, u8 flag at "
        "+0x08 where only 1 is true, +0x09..+0x0b unread; key=u32 at +0x00 and u64 "
        "at +0x08 match the pending 0x017c request, +0x04 unread; row_count=signed "
        "byte at +0x70 compared unsigned with no clamp to 8; drop_boundary=rows are "
        "lost while the temporary carrier byte +8 is nonzero, and no pending request "
        "reaches the CRT invalid parameter routine; readiness=appended entry count, "
        "unused rows included, must equal the 0x017c header u16 at +0x74; "
        "member_row_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/content-group-member-rows.md; "
        "evidence_tier=STATIC"
    ),
    "c2s-012d": (
        "retail_client_analysis=FUN_00776760 writes opcode 0x012d and record size "
        "0xc8 after FUN_006EE680 and FUN_0075E3A0 stage a generic event command; "
        "wire_send_path=FUN_004D6D30->FUN_004E0240->FUN_00DAE010; observed=126 "
        "total 216-byte subpackets across combat and noncombat scenarios; "
        "client_prechecks=50-byte combined script-string limit, command burst "
        "blocker, _canExecuteCommand, and dynamic command.canFire; "
        "command_id_mapping=resolved for owner ids in the 0xa0f00000 static-actor "
        "block: application offset 0x04 low16 joins 100/100 /Command staticactor "
        "rows and 88/100 gameCommand rows; non_gameCommand_command_actors=12; "
        "event_owner_scope=26/126 owners are outside the static block and are not "
        "masked; pattern_scope=general EventStart envelope, with static owners in "
        "61/64 combat-example and 39/62 other occurrences; retained_sample_cap="
        "41/60 staticactor and 29/60 gameCommand joins; direct_gameCommand_scalar="
        "unproven; "
        "semantic_status=decomp_routed; "
        "prior_label=MapClientOpcode::EventStart; conflict=implementation anchor "
        "lacks a source-owned declaration; client_only=route, pre-checks, and "
        "payload shape do not establish server behavior; separate_family="
        "0x01c3..0x01df social/mail/search emitters excluded"
    ),
    "c2s-00ce": (
        "retail_client_analysis=FUN_00763DC0 and FUN_0076D610 each build opcode "
        "0x00ce with record size 0x38 and call FUN_004D6D10; wire_send_path="
        "FUN_004D6D10->FUN_004E0240->FUN_00DAE010; observed=2 retained "
        "72-byte subpackets in cutscene_book.pcapng; application_payload=40 bytes; "
        "semantic_status=decomp_routed; naming=placeholder retained because retail "
        "does not establish a stable operation noun; prior_label="
        "MapClientOpcode::Opaque0xCE; conflict=implementation anchor lacks a "
        "source-owned declaration; client_only=builder route and shape do not "
        "establish server behavior"
    ),
    "s2c-01cb": (
        "retail_client_analysis=opcode 0x01cb routes through ZoneProtoDown callback "
        "slot 173 to FUN_00DB8FA0; callback_body=ret 0xc with no payload reads or "
        "state writes; semantic_status=decomp_routed; naming=placeholder retained "
        "because retail does not establish a clientbound packet noun; "
        "prior_label=MapServerOpcode::SendBlacklist; conflict=implementation anchor "
        "and packet noun lack a source-owned declaration; separate_direction=c2s "
        "FUN_004CA100 emits opcode 0x01cb through the zone send path, which does not "
        "supply clientbound semantics; client_only=no-op callback routing does not "
        "establish server behavior"
    ),
    "s2c-0196": (
        "retail_client_analysis=FUN_00576050 expands application byte +1 into eight "
        "flags and reads eight u16 values at +2..+0x10; state_writer=FUN_0075D2D0 "
        "writes flags at +0x84..+0x8b and u16 values at +0x8c..+0x9a; "
        "client_api=WorldMaster._getSpecialEventWork reads the same arrays through "
        "FUN_0075D390 and FUN_0075D3A0; application_payload=24 bytes with a six-byte "
        "tail; observed=11 retained 56-byte subpackets across 8 captures; "
        "retained_values=flags zero,eventWork6 one,other eventWork values zero,tail zero; "
        "corpus_aggregate=12 events; semantic_status=decomp_routed; naming=client-derived "
        "from the WorldMaster SpecialEventWork API and matching state arrays; "
        "client_only=operation and field layout do not establish server behavior; "
        "prior_label=MapServerOpcode::SetSpecialEventWork; "
        "conflict=implementation anchor lacks a source-owned declaration; "
        "client_evidence=BCS-Y-0585,BCS-Y-0226"
    ),
    "s2c-018a": (
        "retail_client_analysis=FUN_00576380 forwards application payload through "
        "FUN_006C82A0 to FUN_006C6A70; application_payload=120 bytes; "
        "map_build=u32 keys at +0x40 to u64 values at +0; loop_bound=signed low byte "
        "at +0x60; unread_tail=20 bytes at +0x64..+0x77; "
        "commit=FUN_006C58C0 reconciles the temporary ordered map into the persistent "
        "child +0x10 state by removing absent keys and inserting or replacing changed values; "
        "consumer_route=frame FUN_00578970 reaches FUN_006CDF20, which passes child +0x10 state "
        "to FUN_006C2200; change_drain=FUN_006C2200 drains the state +0x0c changed-key list and "
        "reaches non-mutating FUN_00700E70 and FUN_00700FF0 _onUpdateGroupCurrent fire sites; "
        "u32_domain=changed snapshot key marshaled by FUN_00585020 as a numeric callback argument; "
        "u64_domain=GroupBase-reference state-pair key looked up by FUN_006C1510 and FUN_006D1020 "
        "and copied with the resolved GroupBase pointer into a GroupReferenceRecord; "
        "u64_low_component=opaque first GroupBase-reference identity component copied from a matched "
        "group-list node at +0x10 and used as the unsigned secondary ordering component; "
        "u64_high_component=opaque second GroupBase-reference identity component copied from the same "
        "node at +0x14 and used as the unsigned primary ordering component; "
        "component_boundary=zero-zero is the null pair, but all construction, writer, comparator, reader, "
        "direct-caller, and callback-preparation paths preserve both dwords without exposing an independent "
        "domain for either component; "
        "consumer_boundary=positive callback consumer and field domains, with no Group::SharedWork "
        "virtual call in the commit body and both u64 components remaining opaque; "
        "corpus_aggregate=1 event; retained_payload_evidence=1 136-byte subpacket with a 120-byte "
        "inner body in login.pcapng, whose 104 captured bytes after the 16-byte game-message prefix "
        "are zero, therefore count zero and an empty input snapshot; "
        "semantic_status=decomp_routed; naming=placeholder retained because callback identity "
        "does not establish a stable packet noun; candidate_label=SetActiveLinkshellPacket "
        "is an imported source-manifest term, not retail-proven; client_only=ordered-map "
        "reconciliation and Lua callback routing do not establish server behavior; "
        "prior_label=MapServerOpcode::SetActiveLinkshell; "
        "conflict=implementation anchor and packet noun lack a source-owned declaration; "
        "client_evidence=BCS-Y-0578,BCS-Y-0888,BCS-Y-1632,BCS-Y-1633,BCS-S-0244"
    ),
    "s2c-0193": (
        "retail_client_analysis=FUN_00578C90 switches application u32 +0x00; "
        "application_payload=8 bytes; third_scalar=packet-header u32 +0x08, not application +0x08; "
        "derived_value=zero when application +0x04 is 0xffffffff, otherwise header_clock plus application_delta; "
        "route_state=structurally bounded 0x3c-byte RaptureElementContainer+0x510 member; "
        "separate_member=0x58-byte RaptureUserControl at RaptureElementContainer+0x17758; "
        "subop_routes=0x00..0x0f write a sixteen-entry u32 vector at index subopcode through FUN_0075F3E0; "
        "the runtime-length error path still reaches the raw write; paired reader=FUN_0075F420; "
        "occupancy_reader=MyPlayer _getOccupancyContentsTime decrements Lua arguments 1..16 to native "
        "indices 0..15, deterministically matching sixteen documented client presentation rows; "
        "scalar_readers=0x10 _getNormalBehestTime,0x11 _getCompanyBehestTime,0x12 _getWarpRecastTime,"
        "0x16 _getNMRushUpdateTime from same-owner slots +0x10/+0x14/+0x18/+0x1c; "
        "presentation=Lua timer paths consume stored values as endpoints; clock_contract=the packet-header "
        "clock is Unix-compatible whole seconds and application values are offsets in the same integer unit; "
        "captured_0x12_delta=900 produces a stored endpoint about 900 seconds after frame completion; "
        "timer_boundary=no authoritative eligibility, reset policy, or server scheduling established; "
        "actioncheck=0x13 queries on 0xffffffff or writes ActionCheck u32 +0x38; predicate=signed greater than zero; "
        "positive_effect=insert absent actor key during battle-result record staging and erase equal actor keys "
        "during queued-record drain; suppressed_effect=zero and negative values cause no local container mutation; "
        "selector_exclusions=0x7c000062,0x10000000..0x10ffffff,0x14000000..0x14ffffff; "
        "null_state_exclusion=queued-record drain also excludes null route state +0x4; "
        "result_boundary=insert iterator local and unused, erase count ignored; "
        "edge_boundary=no packet emission, Lua/N-API result, UI, movement, animation, targeting, or actor-state edge; "
        "0x14 guards zero-to-one around FUN_0075B300 setup slots +0x04/+0x10/+0x1c/+0x28, "
        "whose resolved RaptureUserControl targets increment u32 counts +0x18/+0x2c/+0x40/+0x54 "
        "and register RaptureCommands callbacks where applicable; 0x15 reaches FUN_00576020 and "
        "FUN_0075B360 for inverse count-tested decrements and guard clear; observed=9 retained "
        "40-byte subpackets across 8 captures; "
        "retained_subops=0x14 x8, 0x12 x1; retained_values=header/app_delta pairs "
        "50e0f492/15,50e0e9d5/15,50e11de8/2,50e0eddb/900,50e0eddb/2,"
        "50e0f7f2/2,50e0eb11/2,50e0ec64/2,50e15b05/2; retained_order=return_to_inn "
        "has 0x12 then 0x14 in one frame; captured_0x12_store=0x50e0f15f; "
        "corpus_aggregate=9 events; unresolved=+0x510 state class, computed or dynamic "
        "indirect ActionCheck consumers, high-level ActionCheck ordered-container purpose; "
        "first_reader_wrappers=FUN_00705450,FUN_007054D0,"
        "FUN_00705510,FUN_00705550,FUN_00706A00; "
        "semantic_status=decomp_routed; naming=placeholder retained because "
        "retail does not establish a stable packet noun; candidate_label=SetControlStatePacket "
        "is an imported source-manifest term, not retail-proven; client_only=multiplexed "
        "timer/config/command route does not establish server behavior, server policy, server scheduling, "
        "or login causality; "
        "prior_label=MapServerOpcode::SetControlState; "
        "conflict=implementation anchor and packet noun lack a source-owned declaration; "
        "client_evidence=BCS-Y-0584,BCS-Y-0990,BCS-Y-0991,BCS-Y-0992,BCS-Y-0993,"
        "BCS-Y-0996,BCS-Y-0997,BCS-Y-0998"
    ),
    "s2c-018f": (
        "retail_client_analysis=FUN_00576C60 forwards opcode 0x018f into "
        "FUN_0076BE30; direct_payload_reads=none in wrapper and worker; "
        "application_payload=8 bytes, zero in all retained samples but semantically "
        "unknown; shared_helper_boundary=FUN_0076B950,FUN_0075F720; "
        "FUN_00759220 only writes a local byte 0xff; observed=15 retained 40-byte "
        "subpackets across 8 captures; corpus_aggregate=28 events; "
        "semantic_status=decomp_routed; naming=placeholder retained because retail "
        "does not establish a stable packet noun; candidate_label=MassSetItemModifierBeginPacket "
        "is an imported source-manifest term, not retail-proven; client_only=route and "
        "payload non-use do not establish server behavior; "
        "prior_label=MapServerOpcode::MassSetItemModifierBegin; "
        "conflict=implementation anchor and packet noun lack a source-owned declaration; "
        "client_evidence=BCS-Y-0581,BCS-Y-0722,BCS-Y-0954"
        "; queue_boundary=shares the per-actor building batch with item records, and "
        "its start command clears the current package and defer flag; "
        "consumer_evidence=xivl-decomp@b460aa45c8c2fdfea73f8088438752d2dfb0d46b:docs/net/item-transaction-failure-and-ordering.md;"
        " evidence_tier=STATIC"
    ),
    "s2c-0191": (
        "retail_client_analysis=FUN_00576D40 forwards opcode 0x0191 into "
        "FUN_0076BF10; direct_payload_reads=none in wrapper and worker; "
        "application_payload=8 bytes, zero in all retained samples but semantically "
        "unknown; shared_helper_boundary=FUN_0076B950,FUN_0075F910,FUN_0075F7C0,"
        "FUN_0076BA10,FUN_00768B10,FUN_007840D0; observed=15 retained 40-byte "
        "subpackets across 8 captures; corpus_aggregate=28 events; "
        "semantic_status=decomp_routed; naming=placeholder retained because retail "
        "does not establish a stable packet noun; candidate_label=MassSetItemModifierEndPacket "
        "is an imported source-manifest term, not retail-proven; client_only=route and "
        "payload non-use do not establish server behavior; "
        "prior_label=MapServerOpcode::MassSetItemModifierEnd; "
        "conflict=implementation anchor and packet noun lack a source-owned declaration; "
        "client_evidence=BCS-Y-0583,BCS-Y-0723,BCS-Y-0955"
        "; queue_boundary=ends the per-actor building batch, including any open item "
        "records for that actor; "
        "consumer_evidence=xivl-decomp@b460aa45c8c2fdfea73f8088438752d2dfb0d46b:docs/net/item-transaction-failure-and-ordering.md;"
        " evidence_tier=STATIC"
    ),
    "s2c-0190": (
        "retail_client_analysis=FUN_00576CD0 forwards opcode 0x0190 through "
        "FUN_0076BE60 and FUN_00768C40 into the client manager update path; "
        "application_payload=0x68 bytes with neutral header dwords at +0/+4, "
        "words[16] at +0x08..+0x47, and an unread 32-byte tail at "
        "+0x48..+0x67; observed=32 retained 136-byte subpackets across 8 captures; "
        "corpus_aggregate=5569 events; field_semantics=unresolved; "
        "semantic_status=decomp_routed; naming=placeholder retained because retail "
        "does not establish a stable packet noun; candidate_label=MassSetItemModifierPacket "
        "is an imported source-manifest term, not retail-proven; client_only=route and "
        "shape do not establish server behavior; prior_label=MapServerOpcode::MassSetItemModifier; "
        "conflict=implementation anchor and packet noun lack a source-owned declaration; "
        "client_evidence=BCS-Y-0582,BCS-Y-0721,BCS-Y-0951,BCS-Y-0952,BCS-Y-0953"
    ),
    "s2c-018b": (
        "retail_client_analysis=FUN_005763A0 forwards opcode 0x018b through "
        "FUN_006C5DF0 and FUN_006C5240 into the client Group/SharedWork layout path; "
        "application_payload=0x38 bytes with a u64 group id at +0x00, member actor "
        "id u32 at +0x08, localized-name u32 at +0x0c, signed layout-id dword at "
        "+0x10, name descriptor byte at +0x14, byte at +0x15 unread by the builder, "
        "and layout name char[34] at +0x16; observed=31 retained 88-byte subpackets "
        "across 13 captures; semantic_status=decomp_routed; naming=client-derived "
        "from the Group/SharedWork layout path; client_only=route and shape do not "
        "establish server behavior; alternate_spelling=SetGroupLayoutIdPacket; "
        "prior_label=MapServerOpcode::SetGroupLayoutId; conflict=implementation "
        "anchor lacks a source-owned declaration; client_evidence=BCS-Y-0579 "
        "dispatcher and BCS-Y-0889 GroupSharedWork layout path; field_map=u64 group "
        "id at +0x00, u32 member actor id at +0x08 (INFERRED), u32 name id at +0x0c, "
        "s32 layout id at +0x10 where -1 discards the packet, u8 name descriptor "
        "byte at +0x14, +0x15 unread by the builder, name string at +0x16; "
        "apply=replaces one member layout id, name fields apply only to pending "
        "entries; callback=_onUpdateMemberInformation with the one-based member "
        "slot; "
        "apply_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/group-layout-apply.md; "
        "evidence_tier=STATIC"
    ),
    "s2c-0187": (
        "retail_client_analysis=FUN_00576390 forwards opcode 0x0187 through "
        "FUN_006C8340 and FUN_006C6B20 into the client Group/SharedWork "
        "property-update path; application_payload=0x40 bytes with a u64 group id at "
        "+0x00, occupying group id at +0x10, localized-name u32 at +0x18, and name "
        "char[36] at +0x1c; observed=33 retained 96-byte subpackets across 13 "
        "captures; semantic_status=decomp_routed; naming=client-derived from the "
        "occupancy Group/SharedWork path; client_only=route and layout do not "
        "establish server behavior; prior_label=MapServerOpcode::SetOccupancyGroup; "
        "conflict=implementation anchor lacks a source-owned declaration; "
        "client_evidence=BCS-Y-0575 dispatcher and BCS-Y-0885 "
        "GroupSharedWork_SetOccupancy; field_map=u64 group id to change at +0x00, "
        "+0x08..+0x0f unread on this route, u64 occupying group id at +0x10, u32 "
        "name id at +0x18 with zero stored as -1, name string at +0x1c; apply_gate=a "
        "held group record and a kind record byte equal to 0x0f; side_effect=also "
        "renames the group at +0x00 when the name string differs; "
        "callback=_onUpdateGroupInformation when pair or name changes at WorkSync "
        "state 2; "
        "apply_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/group-occupancy-apply.md; "
        "evidence_tier=STATIC"
    ),
    "s2c-018d": (
        "retail_client_analysis=FUN_004DC690 case 0x018d calls FUN_00575550 and "
        "FUN_0055CF70; wire_layout=data/s2c_018d_wire_layout.json; "
        "subpacket_size=0x2b8; application_size=0x298; application_header=0x10; "
        "record_offset=0x10; record_stride=0x28; wire_capacity=16; "
        "count_offset=0x290; count_width=1; count_load=MOVSX; count_check=none; "
        "storage_record_offset=0x18; storage_record_stride=0x78; "
        "observed_events=592; observed_counts=1x415,2x177; "
        "first_outward_consumer=native MapScreenControl UI property presentation; "
        "presentation_projection=wire +0x14 and +0x1c become X:Int and Z:Int after "
        "CVTTSS2SI; middle_projected_float=not read by the presentation consumer; "
        "record_lookup=wire +0x00 is the primary tagged-referent selector, +0x08 is "
        "fallback only after signed -1, and +0x0c is eligibility-only; "
        "helper_outputs=resolved Utf8String minus every literal !!! becomes "
        "Text:String, and matched referent +0x00 becomes Layout:Int; "
        "template_boundary=MapMarkerParty is a Template:String value, not a packet "
        "or native class name; static_resource_boundary=no runtime edge joins marker "
        "resources to 0x018D; semantic_status=decomp_routed; "
        "name_boundary=placeholder retained; client_only=route, layout, and "
        "presentation do not establish server behavior; member_lookup=application "
        "+0x00 u64 is a group id, zero selects the first group of kind 0x2711; "
        "record +0x00 is a member actor id and +0x08 a fallback member actor id; "
        "Text is the member name and Layout the member layout id; no evidence names "
        "record +0x0c; "
        "member_lookup_evidence=xivl-decomp@0639836a47760beba608f05d97cafef52c868ffe:docs/net/s2c-018d-client-consumer.md#member-lookup-behind-text-and-layout; "
        "evidence_tier=STATIC"
    ),
    "c2s-012f": (
        "retail_client_analysis=FUN_0075E770 writes opcode 0x012f and record size 0x38, "
        "then sends a leading caller dword, a 32-byte zero-initialized staging area "
        "populated by a runtime-length generic range copy, and an unwritten four-byte "
        "stack tail through FUN_004D6D30; client_route=CharaBase and DirectorBase "
        "_updateWork via FUN_00767FC0 and FUN_00767C00; observed=44 72-byte "
        "subpackets; tail_distribution=8 distinct values including zero; "
        "tail=record+0x3c is unwritten by the builder and nonconstant on wire; "
        "semantic_status=decomp_routed; naming=tentative, derived from the client "
        "_updateWork operation; prior_label=ActorWorkUpdatePacket; "
        "conflict=ActorWorkUpdatePacket implementation noun unsupported by retail; "
        "prior_label=ParameterDataRequestPacket; "
        "conflict=ParameterDataRequestPacket server noun unsupported by retail"
    ),
    "c2s-0135": (
        "no_pcap_evidence; semantic_status=decomp_routed; "
        "naming=tentative, derived from the registered client Lua N-API operation; "
        "retail_client_analysis=FUN_00705EB0 is MyPlayer vtable slot 112 and "
        "the _getAchievementRate implementation; FUN_005819A0 returns the "
        "first runtime argument-vector entry +0x8 value on the valid path; "
        "FUN_0075ECD0 emits that achievement-id lookup key as the sole u32 "
        "payload in opcode 0x0135 with packet length 0x18; exact server packet "
        "class and request noun remain unproven; "
        "prior_label=BindingSubscribeRequestPacket; "
        "conflict=prior implementation label unsupported by retail"
    ),
}

BATTLE_EFFECT_PRESENTATION_NOTES = (
    "concrete_visual=FUN_00843B50 constructs CharaActionVisual, whose primary slots +0x54, "
    "+0x58, and +0x60 resolve to FUN_00798BF0, FUN_00799C90, and FUN_00798A40; "
    "resource_behavior=the +0x54 and +0x58 paths call FUN_00D39290 and "
    "FUN_006320C0 for resource lookup and slot assignment, +0x58 explicitly builds a "
    "/client/vfx/ path, and +0x60 only dispatches bounded category names; "
    "queue_back_pointer=visual +0x24 resolves to CharaActionQue slot 9 FUN_00843DE0 "
    "and visual +0x1c resolves to slot 7 FUN_00844660; "
    "controller_targets=slots 2..5 reach visual dispatch and local flags, "
    "RaptureSchEffectController +0x18 resolves to membership test FUN_0080B6C0, slot 11 "
    "reaches FUN_00846220 then constant-one slot 10 FUN_007254A0, and slot 12 reaches "
    "FUN_00843E20 then visual record accessor FUN_00799FE0; "
    "unresolved_virtuals=factory-created action-object +0x2c, +0x34, and related calls "
    "remain runtime-polymorphic; presentation_boundary=the concrete route proves "
    "category-specific visual/VFX resource lookup and load-assignment attempts plus local "
    "queue flag updates, not an exact animation resource, named controller state "
    "transition, completion callback, or restored producer opcode"
)


def scrub_emulator_notes(notes: str) -> tuple[str, int]:
    """Remove unsupported server-source notes while preserving local evidence tails."""
    cleaned = []
    removed = 0
    for part in (part.strip() for part in notes.split(";") if part.strip()):
        if part.startswith(UNSUPPORTED_NOTE_PREFIXES):
            removed += 1
            _, separator, local_tail = part.partition(" | ")
            if separator and local_tail:
                cleaned.append(local_tail.strip())
            continue
        if part.startswith("reference_doc="):
            removed += 1
            _, separator, local_tail = part.partition(" | ")
            if separator and local_tail:
                cleaned.append(local_tail.strip())
            continue
        cleaned.append(part)
    return "; ".join(cleaned), removed


def localize_decomp_anchor_evidence(entry: dict) -> tuple[bool, bool]:
    """Localize supported anchor citations and remove unsupported external ones."""
    evidence = LOCAL_DECOMP_ANCHOR_EVIDENCE.get(entry.get("decompAnchor"))
    if evidence is None:
        parts = [
            part.strip() for part in entry.get("notes", "").split(";") if part.strip()
        ]
        retained = [
            part
            for part in parts
            if not (
                part.startswith("decomp_anchor_evidence=")
                and not part.partition("=")[2].startswith("data/")
            )
        ]
        if retained != parts:
            entry["notes"] = "; ".join(retained)
            return False, True
        return False, False

    token = f"decomp_anchor_evidence={evidence}"
    parts = [part.strip() for part in entry.get("notes", "").split(";") if part.strip()]
    replaced = False
    localized = []
    for part in parts:
        if part.startswith("decomp_anchor_evidence="):
            if part != token:
                replaced = True
            if token not in localized:
                localized.append(token)
        else:
            localized.append(part)
    if not any(part.startswith("decomp_anchor_evidence=") for part in parts):
        localized.append(token)
        replaced = True
    if replaced:
        entry["notes"] = "; ".join(localized)
    return replaced, False


def swap_managed_prefix(current: str, expected_old: str, new_notes: str):
    """Replace an owned prefix idempotently while preserving an appended tail."""
    # new_notes may start with expected_old, so test the applied form first.
    if current.startswith(new_notes):
        return current, "skipped"
    # An empty expected prefix is only valid for a pristine empty field.  Do
    # not treat it as a wildcard, or an unrelated note would be overwritten
    # and a rerun could duplicate the managed block.
    if not expected_old:
        if not current:
            return new_notes, "applied"
        return current, "mismatch"
    # Pcap reconciliation removes this leading evidence token after overrides.
    if new_notes.startswith(expected_old + ";") and current.startswith(
        new_notes[len(expected_old) + 1 :].lstrip()
    ):
        return current, "skipped"
    if current.startswith(expected_old):
        return new_notes + current[len(expected_old) :], "applied"
    return current, "mismatch"


def apply_client_semantics(top: dict) -> tuple[int, int]:
    """Attach the client-body evidence to catalog rows."""
    evidence = json.loads(CLIENT_SEMANTICS_PATH.read_text(encoding="utf-8"))
    applied = 0
    errors = 0

    for row in evidence["rows"]:
        matches = [
            entry
            for entries in top["lists"].values()
            for entry in entries
            if entry["opcodeHex"] == row["opcodeHex"]
            and entry["direction"] == row["direction"]
            and entry.get("decompAnchor") == row["function"]
        ]
        if len(matches) != 1:
            print(
                f"  WARN: client semantics {row['id']} matched {len(matches)} catalog rows"
            )
            errors += 1
            continue

        entry = matches[0]
        if row["id"] in CLIENT_SEMANTICS_SPECIAL_NOTES:
            login_parts = [
                part.strip()
                for part in entry.get("notes", "").split(";")
                if part.strip().startswith("login_")
            ]
            entry["notes"] = "; ".join(
                [CLIENT_SEMANTICS_SPECIAL_NOTES[row["id"]], *login_parts]
            )

        parts = [
            part.strip() for part in entry.get("notes", "").split(";") if part.strip()
        ]
        parts = [
            part
            for part in parts
            if not part.startswith("client_semantics_evidence=")
            and not part.startswith("dependency_status=")
        ]
        if row["id"] in {"s2c-00da", "s2c-00e1"}:
            presentation_keys = (
                "concrete_visual=",
                "resource_behavior=",
                "queue_back_pointer=",
                "controller_targets=",
                "unresolved_virtuals=",
                "presentation_boundary=",
            )
            parts = [part for part in parts if not part.startswith(presentation_keys)]
            parts.extend(
                part.strip()
                for part in BATTLE_EFFECT_PRESENTATION_NOTES.split(";")
                if part.strip()
            )
        if row["status"] == "closed":
            parts = [
                part
                for part in parts
                if not part.startswith("decomp_anchor_evidence=")
                and not part.startswith("decomp_anchor_locator=")
            ]
        elif not any(part.startswith("decomp_anchor_evidence=") for part in parts):
            local_evidence = LOCAL_DECOMP_ANCHOR_EVIDENCE.get(row["function"])
            if local_evidence is None:
                print(f"  WARN: no local anchor evidence for open row {row['id']}")
                errors += 1
                continue
            parts.extend(
                [
                    f"decomp_anchor_evidence={local_evidence}",
                    f"decomp_anchor_locator={row['function']}",
                ]
            )
        parts.extend(
            [
                f"client_semantics_evidence=data/client_opcode_semantics.json#{row['id']}",
                f"dependency_status={row['status']}",
            ]
        )
        entry["notes"] = "; ".join(parts)
        if row["id"] in {
            "s2c-00da",
            "s2c-00e1",
            "s2c-0187",
            "s2c-018a",
            "s2c-018b",
            "s2c-018d",
            "s2c-018f",
            "s2c-0190",
            "s2c-0191",
            "s2c-0193",
            "s2c-0196",
            "s2c-01cb",
            "c2s-00ce",
            "c2s-012d",
        }:
            entry["confidence"] = "decomp_routed"
        elif row["id"] == "c2s-012f":
            entry["confidence"] = "decomp_routed"
        elif row["id"] == "c2s-0135":
            entry["confidence"] = "decomp_routed"
        if row["id"] == "c2s-012d":
            entry["implementationAnchor"] = None
        applied += 1

    return applied, errors


def apply_battle_result_semantics(top: dict) -> tuple[int, int]:
    """Apply the battle-result route and field contract."""
    evidence = json.loads(BATTLE_RESULT_SEMANTICS_PATH.read_text(encoding="utf-8"))
    applied = 0
    errors = 0

    for row in evidence["rows"]:
        matches = [
            entry
            for entry in top["lists"]["MapClientbound"]
            if entry["opcodeHex"] == row["opcodeHex"]
        ]
        if len(matches) != 1:
            print(
                f"  WARN: battle-result row {row['opcodeHex']} matched {len(matches)} catalog rows"
            )
            errors += 1
            continue

        entry = matches[0]
        entry["name"] = row["name"]
        entry["implementationAnchor"] = None
        entry["decompAnchor"] = row["function"]
        entry["confidence"] = "decomp_routed"
        aliases = ",".join(row["alternateNames"]) if row["alternateNames"] else "none"
        entry["notes"] = "; ".join(
            [
                "battle_result_semantics=data/battle_result_semantics.json",
                f"shape={row['shape']}",
                f"row_capacity={row['rowCapacity']}",
                f"status={row['status']}",
                f"observed_occurrences={row['observedOccurrences']}",
                f"capture_count={row['captureCount']}",
                f"retained_samples={row['retainedSamples']}",
                f"alternate_names={aliases}",
                "normalized_queue=0x1a0_bytes; header=0x38_bytes; rows=18x0x14",
                "prior_implementation_anchor_conflict=MapServerOpcode_label_is_not_retail_client_implementation_evidence",
                "client_data_boundary=row_identity_only_no_behavior_or_scaling_claim",
            ]
        )
        applied += 1

    return applied, errors


def apply_achievement_lifecycle(top: dict) -> tuple[int, int]:
    """Apply the bounded achievement request and update routes."""
    evidence = json.loads(ACHIEVEMENT_LIFECYCLE_PATH.read_text(encoding="utf-8"))
    applied = 0
    errors = 0

    for row in evidence["rows"]:
        matches = [
            entry
            for entries in top["lists"].values()
            for entry in entries
            if entry["opcodeHex"].lower() == row["opcodeHex"].lower()
            and entry["direction"] == row["direction"]
            and entry.get("service") == "map"
        ]
        if len(matches) != 1:
            print(
                f"  WARN: achievement row {row['id']} matched {len(matches)} catalog rows"
            )
            errors += 1
            continue

        entry = matches[0]
        entry["name"] = row["name"]
        entry["decompAnchor"] = row["function"]
        entry["confidence"] = (
            "confirmed" if row["nameConfidence"] == "confirmed" else "decomp_routed"
        )
        if row["direction"] == "serverbound":
            entry["observedIn"] = []
            entry["payloadLengths"] = []

        observed = row["observedOccurrences"]
        captures = row["captureCount"]
        samples = row["retainedSamples"]
        parts = [
            f"achievement_lifecycle=data/achievement_lifecycle.json#{row['id']}",
            f"retail_client_analysis={row['flow']}",
            f"wire_application={row['fields']}",
            f"application_size={row['applicationSize']}",
            f"observed_occurrences={observed}",
            f"capture_count={captures}",
            f"retained_samples={samples}",
        ]
        if "builderRecordSize" in row:
            parts.append(f"builder_record_size={row['builderRecordSize']}")
        if "observedSubpacketSize" in row:
            parts.append(f"observed_subpacket_size={row['observedSubpacketSize']}")
        if observed == 0:
            parts.append("no_pcap_evidence")
        if row["direction"] == "serverbound":
            semantic_id = f"c2s-{row['opcodeHex'][2:]}"
            parts.extend(
                [
                    f"client_semantics_evidence=data/client_opcode_semantics.json#{semantic_id}",
                    "dependency_status=closed",
                ]
            )
        if row["nameConfidence"] == "tentative_client_operation":
            parts.extend(
                [
                    "naming=tentative, derived from the registered client Lua N-API operation",
                    "exact server method and request policy remain unproven",
                ]
            )
        if row["id"] == "c2s-0135-achievement-rate-request":
            parts.extend(
                [
                    "prior_label=BindingSubscribeRequestPacket",
                    "conflict=prior implementation label unsupported by retail",
                ]
            )
        entry["notes"] = "; ".join(parts)
        applied += 1

    return applied, errors


def apply_dispatch_catalog_completion(top: dict) -> int:
    """Insert missing structural routes without replacing existing evidence."""
    inserted = 0
    evidence = json.loads(ZONE_DISPATCH_PATH.read_text(encoding="utf-8"))
    entries = top["lists"]["MapClientbound"]
    for case in evidence["cases"]:
        if case["is_catchall"]:
            continue
        for opcode_hex in case["opcodes"]:
            if opcode_hex in evidence.get("catalog_exclusions", {}):
                continue
            opcode = int(opcode_hex, 16)
            if any(entry["opcode"] == opcode for entry in entries):
                continue
            entries.append(
                {
                    "name": f"_0x{opcode:04X}",
                    "opcode": opcode,
                    "opcodeHex": f"0x{opcode:04x}",
                    "service": "map",
                    "direction": "clientbound",
                    "implementationAnchor": None,
                    "decompAnchor": None,
                    "observedIn": [],
                    "payloadLengths": [],
                    "confidence": "decomp_routed",
                    "notes": (
                        f"dispatch_slot_evidence=data/zone_dispatch_map.json#cases.{case['case']}; "
                        f"retail_client_analysis=ZoneProtoDown FUN_00DBFD10 opcode {opcode_hex} "
                        f"selects case {case['case']} and callback slot {case['vtable_slot']}; "
                        "naming=placeholder retained; dispatch_boundary=structural callback slot "
                        "does not identify an application handler, payload layout, packet meaning "
                        "or server behavior; no_pcap_evidence"
                    ),
                }
            )
            inserted += 1

    curated = json.loads(DECOMP_OPCODES_PATH.read_text(encoding="utf-8"))
    for row in curated:
        if row.get("source") != "clientbound_dispatch_completion":
            continue
        bucket = {"world": "WorldClientbound"}[row["service"]]
        entries = top["lists"][bucket]
        if any(entry["opcode"] == row["opcode"] for entry in entries):
            continue
        entries.append(
            {
                "name": row["name"],
                "opcode": row["opcode"],
                "opcodeHex": row["opcodeHex"].lower(),
                "service": row["service"],
                "direction": row["direction"],
                "implementationAnchor": None,
                "decompAnchor": None,
                "observedIn": [],
                "payloadLengths": [],
                "confidence": "decomp_routed",
                "notes": "dispatch_slot_evidence=data/decomp_opcodes.json#world.clientbound."
                + row["opcodeHex"].lower()
                + "; "
                + row["evidence"]
                + "; no_pcap_evidence",
            }
        )
        inserted += 1
    for bucket in ("MapClientbound", "WorldClientbound"):
        top["lists"][bucket].sort(key=lambda entry: (entry["opcode"], entry["name"]))
    return inserted


def apply_zone_dummy_cluster(top: dict) -> tuple[int, int]:
    """Replace imported 0x01c3..0x01df s2c nouns with retail no-op routes."""
    entries = top["lists"]["MapClientbound"]
    applied = 0
    inserted = 0
    for opcode in range(0x01C3, 0x01E0):
        opcode_hex = f"0x{opcode:04x}"
        prior_name, prior_anchor = ZONE_DUMMY_CLUSTER_PRIOR[opcode_hex]
        matches = [entry for entry in entries if entry["opcodeHex"] == opcode_hex]
        if len(matches) > 1:
            raise ValueError(f"duplicate MapClientbound row for {opcode_hex}")
        if matches:
            entry = matches[0]
        else:
            entry = {
                "name": f"_0x{opcode:04X}",
                "opcode": opcode,
                "opcodeHex": opcode_hex,
                "service": "map",
                "direction": "clientbound",
                "implementationAnchor": None,
                "decompAnchor": None,
                "observedIn": [],
                "payloadLengths": [],
                "confidence": "decomp_routed",
                "notes": "",
            }
            entries.append(entry)
            inserted += 1

        slot = opcode - 0x011E
        callback_va = 0x00DB8F20 + (opcode - 0x01C3) * 0x10
        function = f"FUN_{callback_va:08X}"
        parts = [
            f"retail_client_analysis=ZoneProtoDown opcode {opcode_hex} case {slot - 2} routes callback slot {slot} to {function}",
            "callback_body=ret 0xc with no payload reads or state writes",
            "semantic_status=decomp_routed",
            "naming=placeholder retained because no retail packet class name is established",
        ]
        consumer = ZONE_DUMMY_APPLICATION_CONSUMERS.get(opcode)
        if consumer:
            parts.insert(
                2,
                f"callback_scope=the ret 0xc body is the ZoneProtoDown callback slot "
                f"only and the application consumer {consumer[0]} is reached through "
                f"the selector FUN_004CE190; callback_scope_evidence=xivl-decomp@"
                f"{SLOT_PAGE_COMMIT}:docs/net/{consumer[1]}; evidence_tier=STATIC",
            )
        if prior_name:
            parts.append(f"prior_packet_label={prior_name}")
        if prior_anchor:
            parts.append(f"prior_label={prior_anchor}")
        if prior_name or prior_anchor:
            parts.append(
                "conflict=imported packet noun and implementation anchor are unsupported by the retail no-op callback"
            )
        parts.extend(
            [
                (
                    "separate_direction=c2s FUN_004CA100 emits opcode 0x01cb through the zone send path, which does not supply clientbound semantics"
                    if opcode == 0x01CB
                    else "separate_direction=the same opcode integer has independent serverbound emitter semantics that do not transfer to this row"
                ),
                "client_only=no-op callback routing does not establish server behavior",
                f"client_re_evidence={ZONE_DUMMY_CLUSTER_EVIDENCE}#s2c-{opcode:04x}",
                "dependency_status=closed",
            ]
        )
        if opcode == 0x01CB:
            parts.append(
                "client_semantics_evidence=data/client_opcode_semantics.json#s2c-01cb"
            )
        if opcode == 0x01CF:
            parts.append(
                "capture_layout_evidence=xivl-captures:derived/payload_layouts.json#layouts.s2c.0x01cf"
            )
        entry["name"] = f"_0x{opcode:04X}"
        entry["implementationAnchor"] = None
        entry["decompAnchor"] = function
        entry["confidence"] = "decomp_routed"
        entry["notes"] = "; ".join(parts)
        applied += 1

    entries.sort(key=lambda entry: (entry["opcode"], entry["name"]))
    return applied, inserted


def apply_low_pair_staging_contract(top: dict) -> int:
    """Apply the bounded low-opcode array and range-erase findings."""
    evidence = "xivl-decomp:docs/net/low-opcode-pair-staging.md"
    contracts = {
        0x0006: (
            "FUN_0081EB90",
            "case_0006=FUN_004DC690 at 0x004DC7D6 passes case-entry EDI+0x17810 to FUN_0081EB90; "
            "range_effect=FUN_00440940 erases the valid full staged range by setting end to begin; "
            "no_per_entry_visitor; application_reads=none in the checked case and erase path",
        ),
        0x0008: (
            "FUN_004DC690",
            "case_0008=0x004DC7E6; application_count=u8 at +0; "
            "application_values=u32 at +4+4*i; application_flags=u8 at +0x24+i; "
            "count_reloaded_after_each_call; no_local_packet_length_or_8_or_11_entry_clamp; "
            "retained_samples=19 with count 1..8, eight zero flag bytes and 48 application bytes; "
            "framing=80-byte subevent,64-byte game message,48-byte application; "
            "lane_ruling=moved_from_WorldClientbound; main_lane_count=19; chat_lane_count=0",
        ),
        0x0009: (
            "FUN_004DC690",
            "case_0009=0x004DC82D; fixed_count=16; application_values=u32 at +4*i; "
            "application_flags=u8 at +0x40+i; minimum_application_read=80; no_local_packet_length_check",
        ),
        0x000A: (
            "FUN_004DC690",
            "case_000a=0x004DC869; fixed_count=32; application_values=u32 at +4*i; "
            "application_flags=u8 at +0x80+i; minimum_application_read=160; "
            "body_contract=reused from xivl-client-structs:manifests/low_switch_remaining_cases.json#case_table",
        ),
        0x000B: (
            "FUN_004DC690",
            "case_000b=0x004DC89D; fixed_count=64; application_values=u32 at +4*i; "
            "application_flags=u8 at +0x100+i; minimum_application_read=320; "
            "no_local_packet_length_check; native_read_extent_is_not_an_observed_packet_size",
        ),
    }
    prior_notes = {
        0x0006: (
            "pcap_only_no_reference_match; service_inferred=map_default_guess; "
            "role=server-to-client mass actor-deletion start marker; opens a delete sequence "
            "whose body packets list actors to exempt and whose end marker (0x0007) commits it. "
            "8-byte body. Same wire integer as the serverbound language-code opcode, "
            "disambiguated by direction. Observed across 9 captures."
        ),
        0x0008: (
            "role=server-to-client mass actor-deletion body (variable-count), game-message opcode"
            " 0x0008. Same numeric value as the transport pong subpacket, but at a different "
            "layer: the transport pong subpacket is the **subpacket type** (raw transport ping, "
            "used in `SubPacket::new_with_flag(false, ...)`), whereas this mass-delete game "
            "message is the **game-message opcode** field inside a type-3 (game-message) "
            "subpacket. The dispatcher routes subpacket-type=8 to `handle_ping` and "
            "subpacket-type=3 + game-message-opcode=0x0008 to the Mass Delete Actor body path. "
            "Despite an x1 (8-byte, single u32 actor) label, retail captures "
            "(`ffxiv_traces/*.pcapng` 0x0008 OUT records) confirm the actual on-the-wire shape is"
            " a **variable-count** list with capacity 11: `u32 count + u32[count] actor_ids + "
            "zero pad to 48-byte body` Body is always 48 bytes (SubPacket size 0x50). `count` is "
            "1..=11 across the surveyed captures. Retail uses this 19x - far more than "
            '0x0009/0x000A/0x000B combined - making it the de-facto "standard" Mass Delete Body '
            "opcode for typical zone-transition exempt lists. The fixed-slot _X16/_X32/_X64 "
            "variants are reserved for batches that exceed 11 actors.; "
            "lane_ruling=moved_from_WorldClientbound; main_lane_count=19; chat_lane_count=0"
        ),
        0x0009: (
            "pcap_only_no_reference_match; service_inferred=map_default_guess; "
            "role=server-to-client mass actor-deletion body carrying up to 16 actor ids (0x10 "
            "hex); 80-byte body (16 x u32 id + 16 pad). Observed 2x during large zone "
            "transitions."
        ),
        0x000A: (
            "pcap_only_no_reference_match; service_inferred=map_default_guess; "
            "role=server-to-client mass actor-deletion body carrying up to 32 actor ids (0x20 "
            "hex); 160-byte body (32 x u32 id + 32 pad). Observed 2x."
        ),
        0x000B: (
            "role=server-to-client mass actor-deletion body carrying up to 64 actor ids (0x40 "
            "hex); 320-byte body (64 x u32 id + 64 pad) by symmetry with the x16 and x32 "
            "variants. inferred_not_observed_in_corpus."
        ),
    }
    for opcode, (function, contract) in contracts.items():
        rows = [r for r in top["lists"]["MapClientbound"] if r["opcode"] == opcode]
        if len(rows) != 1:
            raise ValueError(
                f"low pair staging requires one Map clientbound 0x{opcode:04x}"
            )
        row = rows[0]
        row["decompAnchor"] = function
        row["confidence"] = "decomp_routed"
        managed_notes = (
            "retail_client_analysis="
            + contract
            + "; staging=local u32/u8 pair supplied to FUN_0081F090; "
            "queue_owner=RaptureElementContainer+0x17810; "
            "pair_meanings=u32 element keys to keep and u8 shadow flag, consumed by 0x0007; "
            "server_key_policy=unestablished; client_contract=" + evidence
        )
        current = row.get("notes", "")
        marker = "client_contract=" + evidence
        if current.startswith("retail_client_analysis=case_") and marker in current:
            row["notes"] = managed_notes + current.split(marker, 1)[1]
            continue
        row["notes"], status = swap_managed_prefix(
            current, prior_notes[opcode], managed_notes
        )
        if status == "mismatch":
            raise ValueError(
                f"low pair staging notes do not match the managed prefix for 0x{opcode:04x}"
            )
    samples_path = OPCODES_PATH.parent / "data/vendor/captures/payload_samples.json"
    samples = json.loads(samples_path.read_text(encoding="utf-8"))["samples"]["s2c"][
        "0x0008"
    ]
    if samples["sampleCount"] != 19 or len(samples["samples"]) != 19:
        raise ValueError(
            "low pair staging requires the pinned 19-record 0x0008 product"
        )
    row = next(r for r in top["lists"]["MapClientbound"] if r["opcode"] == 8)
    row["observedIn"] = sorted({s["capture"] for s in samples["samples"]})
    row["payloadLengths"] = sorted({s["sub_size"] for s in samples["samples"]})
    return len(contracts)


def apply_e2_selector_contract(top: dict) -> int:
    """Attach the selected E2 branch contract while preserving later evidence."""
    rows = [r for r in top["lists"]["MapClientbound"] if r["opcode"] == 0xE2]
    if len(rows) != 1:
        raise ValueError("E2 selector contract requires one Map clientbound row")
    row = rows[0]
    managed_notes = (
        "retail_client_analysis=CharaElement slot 9 FUN_0058CCA0 case 0x0058CD81; "
        "application_selector=u32le at +0, read only for the local actor; "
        "local_0x15=FUN_00574ED0(receiver=[Chara+0x80],arg=0x15), then exit before state writes; "
        "local_0x16=FUN_00574EE0(receiver=[Chara+0x80],arg=0x16), then exit before state writes; "
        "local_other=OR bit0 at Chara+0x26D, call FUN_00586F40(parent,0x4FE); "
        "nonlocal=skip selector and local writes; "
        "final_state=byte1 at [parent+0x4E0]+0xBC only for local_other or nonlocal after normal returns; "
        "retained_samples=8 with selectors 0x02 x6 and 0x0F x2; "
        "framing=40-byte subevent,24-byte game message,8-byte application; "
        "dynamic_bridge_effects_state_meanings_and_complete_warp=unproved; "
        "client_contract=xivl-decomp:docs/net/e2-selector-state.md"
    )
    row["notes"], status = swap_managed_prefix(row.get("notes", ""), "", managed_notes)
    if status == "mismatch":
        raise ValueError("E2 selector notes do not match the managed prefix")
    row["decompAnchor"] = "FUN_0058CCA0"
    row["confidence"] = "decomp_routed"
    return 1


def apply_e3_state_index_contract(top: dict) -> int:
    """Retain the E3 input, changed-state and separate table-field contracts."""
    rows = [r for r in top["lists"]["MapClientbound"] if r["opcode"] == 0xE3]
    if len(rows) != 1:
        raise ValueError("E3 state contract requires one Map clientbound row")
    row = rows[0]
    managed_notes = (
        "retail_client_analysis=CharaElement case 0xE3 calls FUN_00588A20; "
        "application_index=u32le at +0; admitted_index=unsigned 0..5; "
        "unchanged_index=no writes or helper calls; packed_state=Chara+0x270,mask0x7C0,shift6; "
        "scene_record=0x14 with two bytes {1,table_flag}, not the incoming index; "
        "table_flags=1,0,1,0,1,1; "
        "table_values=FFFFFFFF,FFFFFFFF,00000204,FFFFFFFF,00000215,FFFFFFFF; "
        "zero_flag_path=FUN_004D7310(parent), then nonnull receiver FUN_00563920(arg=Chara); "
        "tail_dispatch=slot7 with receiver Chara+0xBA0 and table_value as the stack argument; "
        "retained_samples=12 with index0 x3 and index2 x9 across seven captures; "
        "framing=40-byte subevent,24-byte game message,8-byte application; "
        "name_boundary=retained label, index status and forwarded resource meanings unproved; "
        "client_contract=xivl-decomp:docs/net/e3-state-index.md"
    )
    row["notes"], status = swap_managed_prefix(row.get("notes", ""), "", managed_notes)
    if status == "mismatch":
        raise ValueError("E3 state notes do not match the managed prefix")
    row["decompAnchor"] = "FUN_00588A20"
    row["confidence"] = "decomp_routed"
    return 1


def apply_e5_field_staging_contract(top: dict) -> int:
    """Keep the native E5 read extent separate from an observed packet length."""
    rows = [r for r in top["lists"]["MapClientbound"] if r["opcode"] == 0xE5]
    if len(rows) != 1:
        raise ValueError("E5 field staging requires one Map clientbound row")
    row = rows[0]
    managed_notes = (
        "retail_client_analysis=CharaElement FUN_0058CCA0 case 0x0058D246; "
        "application_fields=u8 at +0, u32 words at +8/+0xC, copied bytes at +0x18 with width32; "
        "native_min_application_read=56, game_message_read=72; native_extent_is_not_observed_size; "
        "string_length_word=FFFFFFFF at 0x00F67298, retained value selects strlen in FUN_00447260 BCS-Y-0311; "
        "string_termination=no local NUL or 32-byte scan bound proved; "
        "forwarded_arg0=only low8 bits established, upper24 unproved; "
        "forwarded_words=arg0,word_at_app8,word_at_appC,local_string_pointer; "
        "next_consumer=FUN_0058EB80 forwards unchanged words to FUN_00797C80 with receiver Chara+0xE60; "
        "consumer_time_units_presentation_and_raid_carrier=unproved; "
        "client_contract=xivl-decomp:docs/net/e5-field-staging.md; no_pcap_evidence"
    )
    row["notes"], status = swap_managed_prefix(
        row.get("notes", ""), "no_pcap_evidence", managed_notes
    )
    if status == "mismatch":
        raise ValueError("E5 staging notes do not match the managed prefix")
    row["decompAnchor"] = "FUN_0058CCA0"
    row["confidence"] = "decomp_routed"
    return 1


def apply_shadow_flag_contract(top: dict) -> int:
    """Retain the consumed byte despite zero-valued capture samples."""
    rows = [r for r in top["lists"]["MapClientbound"] if r["opcode"] == 0x17B]
    if len(rows) != 1:
        raise ValueError("Shadow flag contract requires one Map clientbound row")
    row = rows[0]
    managed_notes = (
        "native_route=FUN_004D8860 case0x17B reads game+0x10 then FUN_005752B0 slot89/+0x164; "
        "route_conditions=dispatcher entry gate, nonnull receiver+0x80 and matching LuaActorImpl implementation; "
        "retail_client_analysis=ChangeShadowActorFlagReceiver FUN_0089CC70 BCS-Y-0944 "
        "forwards to FUN_006DBE50 BCS-Y-1814; "
        "application_flag=u8 at +0, not unused padding or a proved boolean-only field; "
        "target_store=full byte at target+0x5D, including an equal value; "
        "changed_value=target virtual slot31 at +0x7C only when old!=new; "
        "pre_post_warp_slots=41/42 at +0xA4/+0xA8 are separate; "
        "remaining_application_bytes=7 with unproved meaning or required value; "
        "retained_samples=55 across16captures with zero application bytes; "
        "framing=40-byte subevent,24-byte game message,8-byte application; "
        "dynamic_callback_visible_effect_and_historical_sender_policy=unproved; "
        "client_contract=xivl-decomp:docs/net/shadow-flag-state.md"
    )
    row["notes"], status = swap_managed_prefix(row.get("notes", ""), "", managed_notes)
    if status == "mismatch":
        raise ValueError("Shadow flag notes do not match the managed prefix")
    row["decompAnchor"] = "FUN_0089CC70"
    row["confidence"] = "decomp_routed"
    return 1


def apply_retained_contracts(top: dict) -> int:
    """Attach bounded retail contracts without treating native sizes as captures."""
    structures = "xivl-client-structs:manifests/"
    search = structures + "search_recruitment_wire_contract.json"
    study = "xivl-captures:studies/group-combat-wire-contracts/README.md"
    outbound = {
        0x01C6: (
            "FUN_004B7CC0",
            40,
            24,
            "recruitment acceptance key; application+0x0c has no established write",
        ),
        0x01C7: (
            "FUN_004B7C10",
            72,
            56,
            "recruitment search controls through FUN_004CFDA0",
        ),
        0x01DC: (
            "FUN_004C7490",
            568,
            552,
            "PcSearch profile update through FUN_00693290 and FUN_00874570",
        ),
        0x01DD: (
            "FUN_004C7300",
            280,
            264,
            "PcSearch tagged filters through FUN_00693650 and FUN_008746E0; name-prefix and paging fields unproved",
        ),
        0x01DE: ("FUN_0085E1B0", 80, 64, "ItemSearchDirectPurchaseWidget request"),
        0x01DF: (
            "FUN_0051A970",
            296,
            280,
            "ItemSearchListWidget request; distinct from clientbound player-search results",
        ),
    }
    outbound_refs = {
        0x01C6: "BCS-Y-0324",
        0x01C7: "BCS-Y-0319",
        0x01DC: "BCS-Y-0326",
        0x01DD: "BCS-Y-0325",
        0x01DE: "BCS-Y-0320",
        0x01DF: "BCS-Y-0693",
    }
    inbound = {
        0x01C6: (
            "FUN_004C9D60",
            "first application byte is acceptance answer; zero emits text 0x0b8d; operation state becomes 12; full extent unknown",
        ),
        0x01C7: (
            "FUN_004B5F50",
            "30 rows of stride 80; count at application+0x960; total at +0x964; minimum read extent 2408, not an observed size",
        ),
        0x01C8: (
            "FUN_004C9BB0",
            "recruitment details reply; status byte at application+0x1e0",
        ),
        0x01DA: (
            "FUN_004B6250",
            "item price view begin reply",
        ),
        0x01DB: (
            "FUN_004B6270",
            "item price view row reply",
        ),
        0x01DC: (
            "FUN_004B6290",
            "item price view end reply",
        ),
        0x01DD: (
            "FUN_004B62C0",
            "item history row reply with flags",
        ),
        0x01DF: (
            "FUN_004C77B0",
            "12-byte header and 92-byte player rows; captured application extent 936; no native capacity clamp",
        ),
        0x01E0: (
            "FUN_004C78A0",
            "indexed comments with big-endian u16 lengths; flag 2 completes request; partial-record continuation unproved",
        ),
    }
    additions = {
        ("MapServerbound", 0x01C8): (
            "selected_row_caller=FUN_004BF4F0 call0x004BF592 supplies words from "
            "[A+0x98+80*I] and [A+0x9C+80*I], A=[owner+0x18], I=caller stack index; "
            "selected_path=local entry byte+0x40 equals2 and signed [A+0x9F8]>I; "
            "cached_pair_block=FUN_004C8390 at0x004C847A supplies [A+0x88]/[A+0x8C] "
            "when the pair is nonzero, call0x004C84A4; switch-state mapping uninspected; "
            "identity_boundary=two supplied u32 words do not prove one logical u64 recruitment ID, "
            "a universal key domain, named UI action or cancellation/leave policy; "
            "caller_contract=xivl-decomp:docs/net/recruitment-1c8-caller-inputs.md"
        ),
        ("MapServerbound", 0x0002): (
            "selected_caller=FUN_004E30A0 at 0x004E3340 supplies first application u32 zero "
            "and sixteen bytes from the data pointer of owner+0x254 string object; "
            "argument_boundary=FUN_00445210 is an accessor, not an actual two-zero-argument call; "
            "caller_gate=after FUN_004E20A0, owner+0x234 nonzero and either owner+0x238 zero "
            "or FUN_004E11F0 nonzero; local_success=forwarder AL nonzero writes owner+0x250=5; "
            "remaining=source-string population and contents, final application u32 initialization, "
            "identity, cadence, delivery and server response unproved; "
            "caller_contract=xivl-decomp:docs/net/zone-value-two-record.md#selected-caller-arguments-and-result; "
            "retained_login=one main-lane 56-byte subpacket,40-byte game message,24-byte application; "
            "observed_application=first twenty bytes zero,closing u32 nonzero; "
            "one_specimen_does_not_identify_the_producer_or_a_required_tail_value"
        ),
        ("MapServerbound", 0x01D3): (
            "retained_login=one main-lane 40-byte subpacket,24-byte game message,8-byte application; "
            "observed_application=first u32 zero,closing u32 nonzero; "
            "one_specimen_does_not_establish_GM_permission_or_operation_identity"
        ),
        ("MapServerbound", 0x012D): (
            "direct_fallback=both _callServerOnCommand and _doServerOnCommand construct this opcode; "
            "direct_fields=+04 command binding reference,+08 self actor+14; event wrappers have a different +08 source; "
            "typed_tail=scalar 00, nil 05, control 06, item 07, adjacent-item group 08, item metadata 09, terminator 0f; "
            "native_boundary=selected runtime descriptor; named_definitions=s2c 0x0132; server_boundary=consumption of queued record; "
            "wire_contract=" + structures + "player_command_wire_contract.json"
        ),
        ("MapClientbound", 0x0132): (
            "application_layout=priority input u8 at +00,selector u8 at +01,name[32] at +02,unresolved tail[6] at +22; "
            "record_producer=NullActorImpl slot49 FUN_0076CA90; "
            "constructor=selector equals runtime byte[0134c3fe] chooses CommandBlock,otherwise CommandNonBlock; "
            "boundary=receipt does not prove the later selected descriptor; "
            "wire_contract=" + structures + "command_descriptor_registration.json; "
            "capture_study=xivl-captures:studies/command-registration/README.md"
        ),
        ("MapClientbound", 0x00D7): (
            "record_layout=application+0, stride 8, u32 value+0 and u8 index+4; count u8 at application+0x80; "
            "setter=FUN_00586870 accepts index below 28; full packet extent and server semantics unresolved; "
            "wire_contract=" + structures + "appearance_record_wire_contract.json"
        ),
        ("MapClientbound", 0x01A6): (
            "native_copy_extent=1520 application bytes; 20 rows of stride 76; first dword zero skips row; "
            "consumer=AreaBase ranking cache; no captured packet length; wire_contract="
            + structures
            + "hamlet_wire_contract.json"
        ),
        ("MapClientbound", 0x01A8): (
            "native_copy_extent=264 application bytes; selectors and factors drive client score lookup; "
            "totals_getter=consumes and frees player score cache; no captured packet length or server scoring policy; "
            "wire_contract=" + structures + "hamlet_wire_contract.json"
        ),
        ("MapClientbound", 0x017A): (
            "retained_corpus=275 packets,338 typed properties; application size 144, stream capacity 135; "
            "max_observed_stream=47 bytes and 6 properties; no type-20002 player-linkshell header or capacity split witnessed; "
            "capture_study=" + study
        ),
        ("MapClientbound", 0x0187): (
            "full_corpus=44 packets across 14 captures; prior 33-packet count describes the retained sample subset; "
            "sequence=occupancy precedes first damage result in selected combat examples; five same-group deletions in party example; "
            "boundary=no disengagement trigger or server ownership policy proved; capture_study="
            + study
        ),
        ("MapClientbound", 0x0195): (
            "retained_corpus=149 packets; application fields are u32 target and u16 indicator with zero u16 tail; "
            "combat_examples=100,100,65535,65535; intermediate damage results lack indicator packets; "
            "boundary=no percentage,rank,formula,per-hit cadence or sentinel meaning proved; capture_study="
            + study
        ),
    }

    def select(bucket: str, opcode: int) -> dict:
        rows = [row for row in top["lists"][bucket] if row["opcode"] == opcode]
        if len(rows) != 1:
            raise ValueError(
                f"retained contract requires one {bucket} 0x{opcode:04x} row"
            )
        return rows[0]

    for opcode, (function, ipc, application, role) in outbound.items():
        row = select("MapServerbound", opcode)
        row["implementationAnchor"] = None
        row["decompAnchor"] = function
        row["confidence"] = "decomp_routed"
        if not row["observedIn"]:
            row["payloadLengths"] = []
        row["notes"] = (
            f"retail_client_analysis={role}; native_ipc_size={ipc}; native_application_size={application}; "
            f"framing=observed subevent adds 16 bytes to IPC size; wire_contract={search}; "
            f"bcsy_ref={outbound_refs[opcode]}; "
            "client_only=construction does not establish server acceptance or policy"
        )
        if not row["observedIn"]:
            row["notes"] += "; no_pcap_evidence"
    for opcode, (function, role) in inbound.items():
        row = select("MapClientbound", opcode)
        if opcode == 0x01E0:
            row["name"] = "_0x01E0"
            row["implementationAnchor"] = None
            row["decompAnchor"] = function
            row["confidence"] = "decomp_routed"
            row["notes"] = "ZoneProtoDown_callback=FUN_00DB90F0 ret 0xc"
        additions[("MapClientbound", opcode)] = (
            f"application_consumer={function} through FUN_004CE190; {role}; "
            "dispatch_order=relative to ZoneProtoDown unestablished; "
            f"wire_contract={search}; server_behavior=unproved"
        )
    registration = select("MapClientbound", 0x0132)
    registration["notes"] = (
        "bcsy_ref=BCS-Y-0594,BCS-Y-0162,BCS-Y-1118,BCS-Y-0280,BCS-Y-0540; "
        "dispatch=FUN_004DC690 -> CharaElement slot9 FUN_0058CCA0 -> FUN_004D8860 case0132 -> "
        "FUN_00574FC0 -> NullActorImpl slot49 FUN_0076CA90; "
        "framing=72-byte subevent,56-byte game message,40-byte application; "
        "direction_asymmetry=c2s 0132 is distinct ItemWorkUpdatePacket via FUN_0075EAC0"
    )
    for (bucket, opcode), note in additions.items():
        row = select(bucket, opcode)
        # Replace the owned suffix so repeated generation is byte-stable.
        prefix = row.get("notes", "").split("; retained_contract=", 1)[0]
        row["notes"] = prefix + "; retained_contract=" + note
    return len(outbound) + len(additions)


def apply_map_social_neighborhood(top: dict) -> tuple[int, int]:
    """Replace inherited 0x01c9..0x01cf c2s nouns with bounded client evidence."""
    entries = top["lists"]["MapServerbound"]
    applied = 0
    errors = 0

    for opcode_hex, ruling in MAP_SOCIAL_NEIGHBORHOOD.items():
        matches = [entry for entry in entries if entry["opcodeHex"] == opcode_hex]
        if len(matches) != 1:
            print(
                f"  WARN: social neighborhood {opcode_hex} matched {len(matches)} rows"
            )
            errors += 1
            continue

        entry = matches[0]
        if entry.get("name") not in ruling["names"]:
            print(
                f"  WARN: social neighborhood {opcode_hex} has unexpected name "
                f"{entry.get('name')}"
            )
            errors += 1
            continue

        entry["name"] = ruling["name"]
        entry["implementationAnchor"] = None
        entry["decompAnchor"] = ruling["function"]
        entry["confidence"] = ruling["confidence"]
        entry["notes"] = ruling["notes"]
        applied += 1

    return applied, errors


def remove_note_token(notes: str, token: str) -> tuple[str, bool]:
    if notes == token:
        return "", True
    prefix = token + ";"
    if notes.startswith(prefix):
        return notes[len(prefix) :].lstrip(), True
    for marker in ("; " + token,):
        start = notes.find(marker)
        if start < 0:
            continue
        end = start + len(marker)
        if end == len(notes) or notes[end] == ";":
            return notes[:start] + notes[end:], True
    return notes, False


def append_note_token(notes: str, token: str) -> str:
    if token in notes:
        return notes
    return f"{notes}; {token}" if notes else token


def clear_unwitnessed_lengths(top: dict) -> int:
    """Retire exact unsupported observed-size lists without inventing replacements."""
    changed = 0
    for bucket, opcode, name, legacy in UNWITNESSED_LENGTHS:
        rows = [r for r in top["lists"][bucket] if r["opcode"] == opcode]
        if len(rows) != 1 or rows[0]["name"] != name:
            raise ValueError(
                f"unwitnessed length identity drift: {bucket} 0x{opcode:04x}"
            )
        row = rows[0]
        if row.get("observedIn") != [] or row.get("payloadLengths") not in (
            [legacy],
            [],
        ):
            raise ValueError(
                f"unwitnessed length evidence drift: {bucket} 0x{opcode:04x}"
            )
        if row["payloadLengths"]:
            row["payloadLengths"] = []
            changed += 1
    return changed


def apply_login_prezone_attributions(top: dict) -> tuple[int, int, int]:
    """Assign login.pcapng observations to the captured main Map/Zone lane."""
    applied = 0
    skipped = 0
    errors = 0
    stale_lane_tokens = (
        "lane_ruling=unresolved_no_s2c_observation",
        "main_lane_count=0",
        "chat_lane_count=0",
    )

    for (
        bucket,
        opcode_hex,
        name,
        wire_direction,
        payload_length,
    ) in LOGIN_PREZONE_ATTRIBUTIONS:
        selected = None
        for entry in top["lists"].get(bucket, []):
            if entry["opcodeHex"] == opcode_hex and entry["name"] == name:
                selected = entry
                break
        if selected is None:
            print(
                f"  WARN: no entry for login attribution {bucket} {opcode_hex} {name}"
            )
            errors += 1
            continue

        evidence = f"{LOGIN_LANE_EVIDENCE}#lanes/main/{wire_direction}/{opcode_hex}"
        observation_evidence = (
            f"{LOGIN_OBSERVATION_EVIDENCE}#inner_opcodes.{wire_direction}.{opcode_hex}"
        )
        attribution = "login_service_attribution=map_main_lane"
        evidence_token = f"login_evidence={evidence}"
        observation_token = f"login_payload_evidence={observation_evidence}"
        identity_token = f"login_capture_sha256={LOGIN_CAPTURE_SHA256}"
        before = (
            list(selected.get("observedIn", [])),
            list(selected.get("payloadLengths", [])),
            selected.get("notes", ""),
        )
        selected["observedIn"] = sorted(
            set(selected.get("observedIn", [])) | {LOGIN_CAPTURE}
        )
        selected["payloadLengths"] = sorted(
            set(selected.get("payloadLengths", [])) | {payload_length}
        )
        notes = selected.get("notes", "")
        tokens = [attribution, evidence_token, identity_token]
        if bucket == "MapServerbound" and opcode_hex in {"0x0002", "0x01d3"}:
            tokens.append(
                f"login_layout_evidence=xivl-captures@{LOGIN_LAYOUT_COMMIT}:"
                f"derived/payload_layouts.json#layouts.c2s.{opcode_hex}"
            )
        if opcode_hex in {"0x01cb", "0x01ce"}:
            tokens.append(observation_token)
        if bucket == "MapClientbound" and opcode_hex == "0x0003":
            tokens.append("wire_layout=data/s2c_0003_wire_layout.json")
        for token in tokens:
            notes = append_note_token(notes, token)
        selected["notes"] = notes

        for entries in top["lists"].values():
            for entry in entries:
                if (
                    entry is selected
                    or entry.get("direction") != selected.get("direction")
                    or entry.get("opcode") != selected.get("opcode")
                    or entry.get("service") == selected.get("service")
                    or entry.get("service") == "lobby"
                ):
                    continue
                competitor_had_capture = LOGIN_CAPTURE in entry.get("observedIn", [])
                if competitor_had_capture:
                    entry["observedIn"] = sorted(
                        set(entry.get("observedIn", [])) - {LOGIN_CAPTURE}
                    )
                    if not entry["observedIn"]:
                        entry["payloadLengths"] = []
                competitor_notes = entry.get("notes", "")
                for token in stale_lane_tokens:
                    competitor_notes, _ = remove_note_token(competitor_notes, token)
                if entry.get("service") != "lobby":
                    competitor_notes = append_note_token(
                        competitor_notes, "login_service_exclusion=map_main_lane"
                    )
                    competitor_notes = append_note_token(
                        competitor_notes, evidence_token
                    )
                    competitor_notes = append_note_token(
                        competitor_notes, identity_token
                    )
                entry["notes"] = competitor_notes

        after = (
            selected.get("observedIn", []),
            selected.get("payloadLengths", []),
            selected.get("notes", ""),
        )
        if before == after:
            skipped += 1
        else:
            applied += 1

    return applied, skipped, errors


def apply_lobby_census_attributions(top: dict) -> tuple[int, int, int]:
    """Apply Lobby witnesses and retire the unsupported cross-service length."""
    applied = 0
    skipped = 0
    errors = 0
    evidence_token = f"lobby_census_evidence={LOBBY_CENSUS_EVIDENCE}"
    identity_token = f"login_capture_sha256={LOGIN_CAPTURE_SHA256}"
    stale_tokens = (
        "no_pcap_evidence",
        "pcap_evidence_dropped=lobby_not_in_capture_corpus",
    )

    unobserved = next(
        (
            entry
            for entry in top["lists"].get("LobbyServerbound", [])
            if entry["opcodeHex"] == "0x0006" and entry["name"] == "_0x0006"
        ),
        None,
    )
    if unobserved is None or unobserved.get("observedIn"):
        print("  WARN: Lobby serverbound 0x0006 has unexpected census attribution")
        errors += 1
    elif unobserved.get("payloadLengths") == [40]:
        unobserved["payloadLengths"] = []
        applied += 1
    elif unobserved.get("payloadLengths") != []:
        print("  WARN: Lobby serverbound 0x0006 has an unexpected length list")
        errors += 1

    for bucket, opcode_hex, name, payload_length in LOBBY_CENSUS_ATTRIBUTIONS:
        selected = next(
            (
                entry
                for entry in top["lists"].get(bucket, [])
                if entry["opcodeHex"] == opcode_hex and entry["name"] == name
            ),
            None,
        )
        if selected is None:
            print(f"  WARN: no entry for lobby census {bucket} {opcode_hex} {name}")
            errors += 1
            continue

        before = (
            list(selected.get("observedIn", [])),
            list(selected.get("payloadLengths", [])),
            selected.get("notes", ""),
        )
        selected["observedIn"] = sorted(
            set(selected.get("observedIn", [])) | {LOGIN_CAPTURE}
        )
        selected["payloadLengths"] = sorted(
            set(selected.get("payloadLengths", [])) | {payload_length}
        )
        notes = selected.get("notes", "")
        for token in stale_tokens:
            notes, _ = remove_note_token(notes, token)
        for token in (evidence_token, identity_token):
            notes = append_note_token(notes, token)
        selected["notes"] = notes

        after = (
            selected.get("observedIn", []),
            selected.get("payloadLengths", []),
            selected.get("notes", ""),
        )
        if before == after:
            skipped += 1
        else:
            applied += 1

    return applied, skipped, errors


def apply_chat_header_routes(top: dict) -> tuple[int, int]:
    """Insert the bound Chat value-2 route and retire a record-layer length."""
    entries = top["lists"]["WorldServerbound"]
    followup = next((entry for entry in entries if entry["opcode"] == 0x012C), None)
    if (
        followup is None
        or followup.get("name") != "_0x012C"
        or followup.get("observedIn") != []
        or followup.get("payloadLengths") not in ([24], [])
    ):
        print("  WARN: World serverbound 0x012c has unexpected retained evidence")
        return 0, 1
    followup["payloadLengths"] = []
    matches = [entry for entry in entries if entry["opcode"] == 2]
    if matches:
        if len(matches) != 1 or any(
            matches[0].get(key) != value
            for key, value in {
                "name": "_0x0002",
                "service": "world",
                "direction": "serverbound",
                "decompAnchor": "FUN_00DB4020",
            }.items()
        ):
            print("  WARN: World serverbound 0x0002 has an unexpected route identity")
            return 0, 1
        return 0, 0
    sources = [
        row
        for row in json.loads(DECOMP_OPCODES_PATH.read_text(encoding="utf-8"))
        if row.get("service") == "world"
        and row.get("direction") == "serverbound"
        and row.get("opcode") == 2
        and row.get("source") == "chat_outbound_header_binding"
    ]
    if len(sources) != 1:
        print("  WARN: Chat value-2 route requires one exact curator record")
        return 0, 1
    source = sources[0]
    entries.append(
        {
            "name": source["name"],
            "opcode": 2,
            "opcodeHex": "0x0002",
            "service": "world",
            "direction": "serverbound",
            "implementationAnchor": None,
            "decompAnchor": "FUN_00DB4020",
            "observedIn": [],
            "payloadLengths": [],
            "confidence": "decomp_routed",
            "notes": f"no_pcap_evidence; decomp_source={source['source']}; evidence={source['evidence']}",
        }
    )
    return 1, 0


def reconcile_pcap_notes(top: dict) -> tuple[int, int, int]:
    """Keep pcap notes aligned with the observedIn evidence they describe."""
    stale_removed = 0
    ambiguity_added = 0
    ambiguity_removed = 0
    stale_tokens = ("no_pcap_evidence", "inferred_not_observed_in_corpus")
    ambiguity_token = f"pcap_service_ambiguous={PCAP_AMBIGUOUS_SERVICES}"
    login_keys = {
        (
            "serverbound" if wire_direction == "c2s" else "clientbound",
            int(opcode_hex, 16),
        )
        for _bucket, opcode_hex, _name, wire_direction, _length in LOGIN_PREZONE_ATTRIBUTIONS
    }

    non_lobby_rows = []
    for entries in top["lists"].values():
        for entry in entries:
            if entry.get("service") == "lobby":
                continue
            non_lobby_rows.append(entry)
            if not entry.get("observedIn"):
                continue
            notes = entry.get("notes", "")
            for token in stale_tokens:
                notes, removed = remove_note_token(notes, token)
                if removed:
                    stale_removed += 1
            entry["notes"] = notes

    by_key: dict[tuple[str, int], list[dict]] = {}
    for entry in non_lobby_rows:
        key = (entry.get("direction"), entry.get("opcode"))
        by_key.setdefault(key, []).append(entry)
    for key, rows in by_key.items():
        observed_rows = [entry for entry in rows if entry.get("observedIn")]
        services = {entry.get("service") for entry in observed_rows}
        for entry in rows:
            notes = entry.get("notes", "")
            if services == {"map", "world"} and entry in observed_rows:
                if ambiguity_token not in notes:
                    entry["notes"] = append_note_token(notes, ambiguity_token)
                    ambiguity_added += 1
            elif key in login_keys:
                entry["notes"], removed = remove_note_token(notes, ambiguity_token)
                if removed:
                    ambiguity_removed += 1

    return stale_removed, ambiguity_added, ambiguity_removed


LAYOUT_MARKER = "; layout_contract="
LAYOUT_COMMIT = "b17a8e6f6f8fabd6d77c667be17bf1675a010117"
_CLUSTER_ROLE = (
    "likely_role=Map action-system request (0x01C3-0x01DF cluster: combat/skill/action "
    "use; specific role TBD via pcap correlation)"
)
_CLUSTER_MEMBER = (
    "24-emitter 0x01C3..0x01DF action-system traffic cluster.",
    "24-emitter 0x01C3..0x01DF cluster.",
)


def _cluster_fixes(role: str) -> list[tuple[str, str]]:
    return [(_CLUSTER_ROLE, f"client_role={role}"), _CLUSTER_MEMBER]


# (bucket, opcode): (page#anchor, field text, [(superseded fragment, replacement)])
LAYOUT_CONTRACTS = {
    ("MapServerbound", 0x0130): (
        "client-update-requests.md#0x0130-group-request",
        "u32 actor id at +0x00, u32 group type at +0x04 (name INFERRED), u32 group id "
        "low at +0x08 and high at +0x0c, zero when asked by type alone",
        [
            (
                "application 16 bytes in four unnamed u32 fields.",
                "application 16 bytes in four u32 fields.",
            ),
            (
                "Group policy and field nouns remain unresolved.",
                "Group policy remains unresolved.",
            ),
        ],
    ),
    ("MapServerbound", 0x0131): (
        "client-update-requests.md#0x0131-item-package-request",
        "u32 owner actor id at +0x00, u8 zero-based item package at +0x04, "
        "+0x05..+0x07 unwritten",
        [],
    ),
    ("MapServerbound", 0x0132): (
        "client-update-requests.md#0x0132-item-work-request",
        "u32 owner actor id at +0x00, u16 item slot at +0x04, u8 item package key at "
        "+0x06, +0x07 unwritten; equality with item package record codes is INFERRED",
        [],
    ),
    ("MapServerbound", 0x0133): (
        "client-update-requests.md#0x0133-group-work-request",
        "u32 group id low at +0x00 and high at +0x04, char[32] work target at +0x08; "
        "the group id join to the 0x017c header is MEASURED in 269 of 270 requests",
        [("unresolved caller-word semantics", "a group id in the caller words")],
    ),
    ("MapServerbound", 0x01C3): (
        "recruitment-request-reply-contract.md#0x01c3-posting",
        "u32 purpose at +0x000, place at +0x004, GL name at +0x008, four 12-byte "
        "groups at +0x00c (u32 category, u32 class or job, u8 rank from, u8 rank to, "
        "u8 people, u8 zero), comment[384] at +0x03c, +0x1bc unwritten",
        [
            (
                "Individual field meanings, server listing policy",
                "Server listing policy",
            )
        ],
    ),
    ("MapServerbound", 0x01C4): (
        "recruitment-request-reply-contract.md#0x01c4-withdraw",
        "recruitment withdraw: u32 zero at +0x00, +0x04..+0x07 unwritten",
        [
            (
                "Bounded recruitment listing-view/browse context",
                "Own recruitment withdraw from the View window",
            ),
        ],
    ),
    ("MapServerbound", 0x01C5): (
        "recruitment-request-reply-contract.md#0x01c5-own-recruitment-query",
        "own-recruitment query: u32 zero at +0x00, +0x04..+0x07 unwritten",
        [
            (
                "Bounded recruitment edit-mode toggle context",
                "Own recruitment query",
            ),
            (
                "The complete edit operation, zero meaning and server policy are "
                "unresolved",
                "Server policy is unresolved",
            ),
        ],
    ),
    ("MapServerbound", 0x01C6): (
        "recruitment-request-reply-contract.md#0x01c6-accept",
        "u32[3] result row +0x00..+0x0b at +0x00, +0x0c unwritten, u32[2] result row "
        "+0x10..+0x17 at +0x10",
        [],
    ),
    ("MapServerbound", 0x01C7): (
        "recruitment-request-reply-contract.md#0x01c7-search",
        "u32 purpose at +0x00, place at +0x04, skill category at +0x08, class or job "
        "at +0x0c, u8 level at +0x10, u8 skill selector mode at +0x11, name char[32] "
        "at +0x12, +0x32..+0x37 unwritten",
        [],
    ),
    ("MapServerbound", 0x01C8): (
        "recruitment-request-reply-contract.md#0x01c8-details",
        "recruitment details request: two u32 key words at +0x00 and +0x04, not sent "
        "when both are zero",
        [
            (
                "Retained detailed sources disagree between recruitment-details and "
                "cancellation/leave/withdraw roles. The current structs "
                "method.c463Limits/c467Limits defers a detailed model. Caller action, "
                "argument identities and the exact operation remain unresolved.",
                "The client sends it to read recruitment details. The meaning of the "
                "key words is unresolved.",
            ),
        ],
    ),
    ("MapServerbound", 0x01D7): (
        "item-search-exchange.md#0x01d7-request-and-0x01e1-reply",
        "u32 selected item id at +0x00, +0x04..+0x07 unwritten",
        [_CLUSTER_MEMBER],
    ),
    ("MapServerbound", 0x01D8): (
        "item-search-exchange.md#item-list-0x01d8-and-0x01df-requests",
        "item list request: u32 category selector at +0x00, four u32 values at "
        "+0x04..+0x13 with unestablished meanings, +0x14..+0x17 unwritten",
        [_CLUSTER_MEMBER],
    ),
    ("MapServerbound", 0x01D9): (
        "item-search-exchange.md#price-view-0x01d9-request",
        "price view request: u32 category selector at +0x00, u32 list element value at "
        "+0x04, u32 item id at +0x08, +0x0c..+0x0f unwritten",
        _cluster_fixes("item price view request"),
    ),
    ("MapServerbound", 0x01DA): (
        "item-search-exchange.md#history-0x01da-request-and-0x01dd-reply",
        "history request: u32 category selector at +0x00, u32 list element value at "
        "+0x04, u32 item id at +0x08, two zero u16 at +0x0c",
        _cluster_fixes("item history request"),
    ),
    ("MapServerbound", 0x01DB): (
        "item-search-exchange.md#0x01db-request-and-0x01de-reply",
        "u32 zero at +0x00, +0x04 unwritten; shared search operation record, answered "
        "by 0x01de; player search profile role is not established",
        [("Neutral ItemSearch marketplace context", "Shared search operation context")],
    ),
    ("MapServerbound", 0x01DE): (
        "item-search-exchange.md#direct-purchase-0x01de-request",
        "24 bytes of price row +0x00..+0x17 at +0x00, u32 quantity at +0x18, u8 row "
        "+0x18 and +0x19 at +0x1c, u16 row +0x1a at +0x1e, char[32] seller name at +0x20",
        [],
    ),
    ("MapServerbound", 0x01DF): (
        "item-search-exchange.md#0x01df-payload",
        "item list text request: u32 category selector at +0x00, char[256] text at "
        "+0x18; the sender applies no bound against 256",
        [],
    ),
    ("MapClientbound", 0x0007): (
        "low-opcode-pair-staging.md#the-0x0007-sweep",
        "no application byte read; deletes elements whose keys are not staged by "
        "0x0008..0x000b, apart from the client guards, then empties the staged vector",
        [],
    ),
    ("MapClientbound", 0x000F): (
        "low-opcode-pair-staging.md#map-0x000f-consumers",
        "CharaElement copies application +0x00..+0x10 to a buffer and does not read "
        "+0x11..+0x17; no consumer of the stored bytes is established",
        [],
    ),
    ("MapClientbound", 0x01C3): (
        "recruitment-request-reply-contract.md#result-bytes-and-text-ids",
        "u8 result at +0x00; 1 emits text 0x0b87, other values emit 0x0b88",
        [],
    ),
    ("MapClientbound", 0x01C4): (
        "recruitment-request-reply-contract.md#result-bytes-and-text-ids",
        "u8 result at +0x00; 1 emits text 0x0b89, other values emit 0x0b8a",
        [],
    ),
    ("MapClientbound", 0x01C5): (
        "recruitment-request-reply-contract.md#0x01c5-own-recruitment-query",
        "u32 key words at +0x00 and +0x04, u32 at +0x08 with no located reader, u8 mode "
        "at +0x0c, u8 at +0x0d which must equal 1 or the stored fields are zeroed",
        [],
    ),
    ("MapClientbound", 0x01C6): (
        "recruitment-request-reply-contract.md#0x01c6-accept",
        "u8 result at +0x00; 1 is success and only 0 emits text 0x0b8d",
        [],
    ),
    ("MapClientbound", 0x01C7): (
        "recruitment-request-reply-contract.md#0x01c7-result-list",
        "row +0x00/+0x04 key words, +0x18 purpose, +0x1c place, +0x20 category, +0x24 "
        "class or job, +0x28 requested, +0x29 current, +0x2a name[32]; more than 30 "
        "rows overruns the client cache",
        [],
    ),
    ("MapClientbound", 0x01C8): (
        "recruitment-request-reply-contract.md#0x01c8-details",
        "u32 purpose at +0x000, place +0x004, GL name +0x008, remaining seconds +0x00c "
        "(INFERRED), four 12-byte groups at +0x010, NUL-terminated comment[384] at "
        "+0x040, name[32] at +0x1c0, u8 status at +0x1e0 where only 1 stores details",
        [],
    ),
    ("MapClientbound", 0x01D7): (
        "item-search-exchange.md#item-list-replies-0x01d7-0x01d8-0x01d9",
        "item list begin; no payload read",
        [],
    ),
    ("MapClientbound", 0x01D8): (
        "item-search-exchange.md#item-list-replies-0x01d7-0x01d8-0x01d9",
        "item list rows: u32 count at +0x000, u32 item id[64] at +0x004, u32 second "
        "value[64] at +0x104; the count is not clamped",
        [],
    ),
    ("MapClientbound", 0x01D9): (
        "item-search-exchange.md#item-list-replies-0x01d7-0x01d8-0x01d9",
        "item list end; no payload read",
        [],
    ),
    ("MapClientbound", 0x01DA): (
        "item-search-exchange.md#price-view-replies-0x01da-0x01db-0x01dc",
        "price view begin; only u32 at +0x10 is read, 1 clears the no-rows flag",
        [],
    ),
    ("MapClientbound", 0x01DB): (
        "item-search-exchange.md#price-view-replies-0x01da-0x01db-0x01dc",
        "price view rows: u32 count at +0x0c, 0x80-byte rows at +0x10; the client "
        "cache holds 20 rows with no bound check",
        [],
    ),
    ("MapClientbound", 0x01DC): (
        "item-search-exchange.md#price-view-replies-0x01da-0x01db-0x01dc",
        "price view end; no payload read",
        [],
    ),
    ("MapClientbound", 0x01DD): (
        "item-search-exchange.md#history-0x01da-request-and-0x01dd-reply",
        "history rows: s8 count at +0x0c, u16 flags at +0x0e where bits 1 and 2 end "
        "the stream, 0x50-byte rows at +0x10, at most 20 kept",
        [],
    ),
    ("MapClientbound", 0x01DE): (
        "item-search-exchange.md#0x01db-request-and-0x01de-reply",
        "reply to the 0x01db request: copies 0x224 bytes from +0x008; +0x00..+0x07 "
        "unread; reader of the copy is not established",
        [],
    ),
    ("MapClientbound", 0x01E1): (
        "item-search-exchange.md#0x01d7-request-and-0x01e1-reply",
        "no payload read; dismissing the item search forms is interpretation",
        [],
    ),
}


def restore_layout_fragments(bucket: str, entry: dict) -> None:
    """Return a row to producer-owned text before the other passes run."""
    notes = entry.get("notes", "").split(LAYOUT_MARKER, 1)[0]
    contract = LAYOUT_CONTRACTS.get((bucket, entry["opcode"]))
    for old, new in contract[2] if contract else ():
        notes = notes.replace(new, old)
    entry["notes"] = notes


def apply_layout_contracts(top: dict) -> int:
    """Attach application layouts and replace superseded role labels."""
    for (bucket, opcode), (page, fields, fixes) in LAYOUT_CONTRACTS.items():
        rows = [r for r in top["lists"][bucket] if r["opcode"] == opcode]
        if len(rows) != 1:
            raise ValueError(f"layout contract requires one {bucket} 0x{opcode:04x}")
        notes = rows[0].get("notes", "")
        for old, new in fixes:
            if old not in notes:
                raise ValueError(
                    f"layout contract fragment missing for {bucket} 0x{opcode:04x}"
                )
            notes = notes.replace(old, new)
        rows[0]["notes"] = (
            f"{notes}{LAYOUT_MARKER}{fields}; layout_evidence=xivl-decomp@"
            f"{LAYOUT_COMMIT}:docs/net/{page}; evidence_tier=STATIC"
        )
    return len(LAYOUT_CONTRACTS)


# (bucket, opcode, name, page, page states STATIC, fact); "docs/" pages are xivl-decomp.
PAGE_CITATION_COMMIT = "9b6579c907285b8463652ff4879dc9016752ef49"
PAGE_CITATIONS = [
    (
        "MapClientbound",
        "0x0002",
        "_0x02Packet",
        "docs/net/session-control-opcodes.md#clientbound-0x0002",
        True,
        "No application byte is read, the source key gets a type 8 element, becomes the current id and seeds the log module, and the receive loop sends c2s 0x0006",
    ),
    (
        "MapClientbound",
        "0x0004",
        "_0x0004",
        "docs/net/session-control-opcodes.md#clientbound-0x0004",
        True,
        "Toggle on container byte +0x54B: the first record resets actors, music and the script engine, the second clears the gate and can trigger a c2s 0x0002 resend",
    ),
    (
        "MapClientbound",
        "0x0005",
        "SetMapPacket",
        "docs/actor/zone-initialization-inputs.md#received-numeric-and-string-inputs",
        False,
        "Application +0 u32 region, +4 u32 zone",
    ),
    (
        "MapClientbound",
        "0x0005",
        "SetMapPacket",
        "docs/net/seam-layout-staging.md#static-repeated-setmap",
        True,
        "+8 u8 is raised to at least 1, zero region stages nothing, the held region stages no layout while byte +0xBC is clear",
    ),
    (
        "MapClientbound",
        "0x000c",
        "SetMusicPacket",
        "docs/net/music-control-runtime.md#wire-fields",
        False,
        "Song id u16 at payload +0, control mode u8 at +2, modes 15..255 do nothing",
    ),
    (
        "MapClientbound",
        "0x000d",
        "SetWeatherPacket",
        "docs/net/weather-transition-runtime.md#packet-fields-and-publication",
        True,
        "Weather id u16 at payload +0, transition duration u8 seconds at +2",
    ),
    (
        "MapClientbound",
        "0x000e",
        "LogoutPacket",
        "docs/net/session-control-opcodes.md#clientbound-0x000e-and-0x0011",
        True,
        "No payload read, resets and requests phase 0x0B (BootupManager mode 1, lobby dial), and the loop sends c2s 0x0004 and tears down the link",
    ),
    (
        "MapClientbound",
        "0x0010",
        "SetDalamudPacket",
        "docs/resource/ambient-garlean-fleet.md",
        False,
        "Unsigned byte at payload +0 selects one of eight meteor scene groups, 8..255 disables all (range detail in xivl-client-structs docs/client-architecture.md)",
    ),
    (
        "MapClientbound",
        "0x0011",
        "QuitPacket",
        "docs/net/session-control-opcodes.md#clientbound-0x000e-and-0x0011",
        True,
        "Requests phase 0x0C (BootupManager mode 2), which leads to PhaseExit and latches container byte +0x504",
    ),
    (
        "MapServerbound",
        "0x0003",
        "ChatMessagePacket",
        "docs/net/map-0003-emitter.md",
        False,
        "Producer at 0x004E0320 builds a 560-byte record with a 544-byte application",
    ),
    (
        "MapServerbound",
        "0x0004",
        "_0x0004",
        "docs/net/zone-tick-cases.md#cases-0x0e-and-0x11",
        False,
        "Sent on s2c 0x000E or 0x0011, size 0x18, application u32 0 is zero and u32 1 is unwritten",
    ),
    (
        "MapServerbound",
        "0x0006",
        "LangaugeCodePacket",
        "docs/net/session-control-opcodes.md#serverbound-0x0006",
        True,
        "8-byte application: u32 0, then the client language dword (0 ja, 1 en, 2 de, 3 fr, 4 chs)",
    ),
    (
        "MapServerbound",
        "0x0007",
        "ZoneInCompletePacket",
        "docs/net/seam-layout-staging.md#static-arrival-records-on-the-wire",
        True,
        "Size 0x18 record from two emitters, application +4 u32 is a stage value or 0xFFFFFFFF",
    ),
    (
        "MapClientbound",
        "0x00ca",
        "AddActorPacket",
        "docs/net/actor-add-and-remove.md#0x00ca",
        True,
        "Application u32 at 0 is the element factory type, used only when the key has no element, a failed create writes through null (not run)",
    ),
    (
        "MapClientbound",
        "0x00cb",
        "RemoveActorPacket",
        "docs/net/actor-add-and-remove.md#0x00cb",
        True,
        "Reads no payload, deletes the element of the sub-event source key unless the ID guard accepts the key",
    ),
    (
        "MapClientbound",
        "0x00cc",
        "ActorInstantiatePacket",
        "docs/actor/actor-instantiation-and-self-player.md#record-layout",
        True,
        "264-byte application: u32, two 32-byte names and a 192-byte tagged stream",
    ),
    (
        "MapClientbound",
        "0x00cd",
        "_0x00CD",
        "docs/actor/current-area-master-list.md#single-area-removal",
        True,
        "Releases the Lua actor implementation (slot 5) and leaves the element, no payload read",
    ),
    (
        "MapClientbound",
        "0x00ce",
        "SetActorPositionPacket",
        "docs/actor/animation-bank-routing.md#receive-case-immediate-arm-and-arrival-stages",
        True,
        "Position, rotation, vector, spawn type and zoning flag, type selects the immediate or staged move",
    ),
    (
        "MapClientbound",
        "0x00cf",
        "MoveActorToPositionPacket",
        "docs/actor/remote-actor-auto-move.md",
        True,
        "Remote actor move record consumed by the auto-move path",
    ),
    (
        "MapClientbound",
        "0x00d2",
        "_0x00D2",
        "docs/net/opcode-handling-bounds.md",
        True,
        "Dispatcher slot with no consumer",
    ),
    (
        "MapClientbound",
        "0x00d3",
        "SetActorTargetAnimatedPacket",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Look-at target in dword 0, also stored at CharaElement +0x12C",
    ),
    (
        "MapClientbound",
        "0x00d4",
        "_0x00D4",
        "docs/actor/heading-records-d4-d5.md",
        True,
        "Server heading record",
    ),
    (
        "MapClientbound",
        "0x00d5",
        "_0x00D5",
        "docs/actor/heading-records-d4-d5.md",
        True,
        "Server heading record",
    ),
    (
        "MapClientbound",
        "0x00d6",
        "SetActorAppearancePacket",
        "docs/actor/appearance-dirty-apply.md",
        False,
        "Appearance index/value records write the actor appearance bank and set the dirty byte",
    ),
    (
        "MapClientbound",
        "0x00d8",
        "SetActorBGPropertiesPacket",
        "docs/net/map-object-binding-requests.md#0x00d8",
        True,
        "u32 layout instance and u16 layout selector bind a MapObjectForChara once per element, even when the layout is not resolved",
    ),
    (
        "MapClientbound",
        "0x00d9",
        "PlayBGAnimation",
        "docs/net/map-object-binding-requests.md#0x00d9",
        True,
        "Four name bytes run a scheduler on the bound object, a non-alphanumeric fourth byte takes a block rebuild branch",
    ),
    (
        "MapClientbound",
        "0x00da",
        "_0x00DA",
        "docs/net/action-effect-requests.md#layout",
        True,
        "u32 selector staged as a self-targeted one-row action record",
    ),
    (
        "MapClientbound",
        "0x00db",
        "SetActorTargetPacket",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Look-at target and weight",
    ),
    (
        "MapClientbound",
        "0x00dc",
        "_0x00DC",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Look-at position and weight",
    ),
    (
        "MapClientbound",
        "0x00dd",
        "_0x00DD",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Two look-at angles and weight",
    ),
    (
        "MapClientbound",
        "0x00de",
        "_0x00DE",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Cancels look-at slot 1, no payload",
    ),
    (
        "MapClientbound",
        "0x00df",
        "_0x00DF",
        "docs/actor/chara-look-at-consumers.md#server-feed",
        True,
        "Look-at target, weight and bone name",
    ),
    (
        "MapClientbound",
        "0x00e1",
        "_0x00E1",
        "docs/net/action-effect-requests.md#layout",
        True,
        "u32 selector, u32 target and u16 control",
    ),
    (
        "MapServerbound",
        "0x00ca",
        "UpdatePlayerPositionPacket",
        "docs/actor/position-report-cadence.md#payload",
        True,
        "32-byte position report: time dword, x/y/z, heading, u16 move state",
    ),
    (
        "MapServerbound",
        "0x00cc",
        "LockTargetPacket",
        "docs/net/target-lock-decide-senders.md",
        True,
        "Lock record writes only its first dword",
    ),
    (
        "MapServerbound",
        "0x00cd",
        "SetTargetPacket",
        "docs/net/target-lock-decide-senders.md",
        True,
        "Select and decide record carrying cursor and decided identities",
    ),
    (
        "MapClientbound",
        "0x012e",
        "SetTalkEventCondition",
        "docs/event/talk-condition-receiver.md#receiver-construction",
        False,
        "Payload +0 priority u8, +1 leaf selector u8, +2 name C string",
    ),
    (
        "MapClientbound",
        "0x012e",
        "SetTalkEventCondition",
        "docs/net/event-message-binding-window.md#slot-behaviour",
        True,
        "Queued before Lua binding, ignored afterwards",
    ),
    (
        "MapClientbound",
        "0x012f",
        "KickEventPacket",
        "docs/event/event-base-callback-arguments.md#type-0-kick-field-roles-and-outgoing-records",
        True,
        "Payload +0 acting key, +4 second key, +8 type, +0x0C dword, +0x10 name, +0x30 64 parameter bytes",
    ),
    (
        "MapClientbound",
        "0x012f",
        "KickEventPacket",
        "docs/event/order-receiver-retry-queue.md#submission",
        True,
        "A refused kick is cloned onto a FIFO retry queue rather than discarded",
    ),
    (
        "MapClientbound",
        "0x0130",
        "RunEventFunctionPacket",
        "docs/script/delegate-command-producer.md#incoming-record-and-receiver",
        False,
        "Payload +0 trigger, +4 owner, +8 event type, +9 event name, +0x29 function name, +0x49 64 tagged parameter bytes",
    ),
    (
        "MapClientbound",
        "0x0130",
        "RunEventFunctionPacket",
        "docs/net/event-message-binding-window.md#slot-behaviour",
        True,
        "Ignored with no reply when the actor is not yet Lua bound",
    ),
    (
        "MapClientbound",
        "0x0131",
        "EndEventPacket",
        "docs/event/npc-emote-condition-wire.md#s2c-0x0131",
        True,
        "Payload +0 actor u32, +4 selector u8, +8 event type u8, +9 event name, types 0-5 and 50-55 act",
    ),
    (
        "MapClientbound",
        "0x0131",
        "EndEventPacket",
        "docs/net/event-message-binding-window.md#slot-behaviour",
        True,
        "Ignored when the actor is not yet Lua bound",
    ),
    (
        "MapClientbound",
        "0x0132",
        "_0x132Packet",
        "docs/input/chara-selection-producers.md#pending-native-command-record-input",
        True,
        "Payload +0 priority, +1 selector, +2 name, NullActorImpl keeps a pending record, LuaActorImpl ignores it",
    ),
    (
        "MapClientbound",
        "0x016a",
        "_0x016A",
        "docs/script/sendlog-sink-chain.md#sl-02-packet-fields-in-the-record",
        True,
        "Part of the 0x0157-0x016A SendLog family",
    ),
    (
        "MapClientbound",
        "0x016b",
        "SetNoticeEventCondition",
        "docs/net/event-message-binding-window.md#0x016b",
        True,
        "Payload +0 priority u8, +1 selector u8, +2 name C string, ignored after Lua binding",
    ),
    (
        "MapClientbound",
        "0x016c",
        "SetEmoteEventCondition",
        "docs/event/npc-emote-condition-wire.md#s2c-0x016c-fields",
        True,
        "Payload +0 priority, +1 selector, +2 emote id u16, +4 name",
    ),
    (
        "MapClientbound",
        "0x016e",
        "InventoryEndChangePacket",
        "docs/net/item-transaction-failure-and-ordering.md#receipt-queue-and-execution",
        True,
        "Inventory change end closes and queues the item command batch",
    ),
    (
        "MapClientbound",
        "0x016f",
        "SetPushEventConditionWithCircle",
        "docs/event/push-condition-receivers.md#circle-receiver-field-layout",
        False,
        "Circle push condition payload layout",
    ),
    (
        "MapClientbound",
        "0x0170",
        "SetPushEventConditionWithFan",
        "docs/event/push-condition-receivers.md#fan-factory-payload-layout",
        False,
        "Fan push condition payload layout",
    ),
    (
        "MapClientbound",
        "0x0171",
        "_0x0171",
        "docs/net/opcode-handling-bounds.md#zone-down",
        True,
        "Dispatcher slot only, no consumer found",
    ),
    (
        "MapClientbound",
        "0x0172",
        "_0x0172",
        "docs/net/opcode-handling-bounds.md#zone-down",
        True,
        "Dispatcher slot only, no consumer found",
    ),
    (
        "MapClientbound",
        "0x0173",
        "_0x0173",
        "docs/net/opcode-handling-bounds.md#zone-down",
        True,
        "Dispatcher slot only, no consumer found",
    ),
    (
        "MapClientbound",
        "0x0174",
        "_0x0174",
        "docs/net/opcode-handling-bounds.md#zone-down",
        True,
        "Dispatcher slot only, no consumer found",
    ),
    (
        "MapClientbound",
        "0x0175",
        "SetPushEventConditionWithTriggerBox",
        "docs/event/trigger-box-reactions.md#receiver-fields-from-the-0x0175-payload",
        True,
        "Trigger box push condition payload layout",
    ),
    (
        "MapServerbound",
        "0x012d",
        "EventStartPacket",
        "docs/event/notice-widget-lifetime.md#matching-condition-and-first-eventstart",
        False,
        "EventStart application offsets: actor +0, owner +4, context +8, CRC32 +0xC, type +0x10, name +0x11 (32), parameters +0x31 (128), 0xB8 bytes total",
    ),
    (
        "MapServerbound",
        "0x012f",
        "WorkStateUpdatePacket",
        "docs/script/job-action-acquisition.md#outgoing-range-request",
        False,
        "Actor work range request built by 0x0075E770 with declared length 0x38",
    ),
    (
        "MapClientbound",
        "0x0134",
        "SetActorStatePacket",
        "docs/actor/locomotion-selection.md#player-ko-movement-and-committed-callback",
        True,
        "Only the low byte of payload +0 is used as the main state, it is stored at element +0xF4 and, except for incoming 1 or 3 on an initialized element, at +0xF0, then scene records 0x39 and 0x3A are posted",
    ),
    (
        "MapClientbound",
        "0x0137",
        "SetActorPropetyPacket",
        "docs/net/work-property-stream.md#stream-records",
        True,
        "Payload is a u8 stream length then records: tag below 0x60 is value width plus u32 hash plus value, higher bands are work targets, an unknown hash is skipped by width",
    ),
    (
        "MapClientbound",
        "0x0139",
        "CommandResultX01Packet",
        "docs/net/combat-result-element.md#staging",
        True,
        "Single-row combat result layout: header through view +0x26, one row read to byte 53, one row is staged regardless of the count",
    ),
    (
        "MapClientbound",
        "0x013a",
        "CommandResultX10Packet",
        "docs/net/combat-result-element.md#staging",
        True,
        "Ten-row form uses parallel arrays with last byte read 179, the row loop uses the wire count with no clamp",
    ),
    (
        "MapClientbound",
        "0x013b",
        "CommandResultX18Packet",
        "docs/net/combat-result-element.md#staging",
        True,
        "Eighteen-row form uses parallel arrays with last byte read 291, the row loop uses the wire count with no clamp",
    ),
    (
        "MapClientbound",
        "0x013c",
        "CommandResultX00Packet",
        "docs/net/combat-result-element.md#staging",
        True,
        "Header-only result (last byte read 39), a nonzero wire count walks rows that were never staged",
    ),
    (
        "MapClientbound",
        "0x013d",
        "SetActorNamePacket",
        "docs/resource/display-name-id-zero.md#payload-layout",
        False,
        "u32 display-name id at +0 (0 becomes 0xFFFFFFFF), 32-byte string at +4, flag byte at +0x24",
    ),
    (
        "MapClientbound",
        "0x0145",
        "SetActorIconPacket",
        "docs/net/actorimpl-receiver-dispatch.md#native-extra-stat-dispatch-and-mutable-holder",
        True,
        "A u32 at payload +0 is delivered to actor implementation slot 85 and stored in the character state word only when changed",
    ),
    (
        "MapClientbound",
        "0x0145",
        "SetActorIconPacket",
        "docs/actor/player-nameplate-icons.md#packed-status-and-the-gm-boundary",
        False,
        "The packed word's user bits 8..15 and system bits 16..18 raise change callbacks and drive nameplate icon selection",
    ),
    (
        "MapClientbound",
        "0x0157",
        "_0x0157",
        "docs/script/sendlog-sink-chain.md#sl-07-family-arms",
        True,
        "0x0157..0x015B: sender actor id at +0, text owner at +4, text id u16 at +8, category u8 at +0xA",
    ),
    (
        "MapClientbound",
        "0x0158",
        "_0x0158",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithActor parameterized shape: body at +0xC with its length taken from the byte at +0x14",
    ),
    (
        "MapClientbound",
        "0x0159",
        "_0x0159",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithActor form with a 0x10-byte tagged big-endian parameter body",
    ),
    (
        "MapClientbound",
        "0x015a",
        "_0x015A",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithActor form with a 0x20-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x015b",
        "_0x015B",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithActor form with a 0x40-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x015c",
        "_0x015C",
        "docs/script/sendlog-sink-chain.md#sl-07-family-arms",
        True,
        "0x015C..0x0160 CustomSender: text owner +0, text id +4, category +6, NUL-terminated sender string at +8",
    ),
    (
        "MapClientbound",
        "0x015d",
        "_0x015D",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "CustomSender shape 1: parameter body at +0x28, length byte at +0x30",
    ),
    (
        "MapClientbound",
        "0x015e",
        "_0x015E",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "CustomSender with a 0x10-byte parameter body at +0x28",
    ),
    (
        "MapClientbound",
        "0x015f",
        "_0x015F",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "CustomSender with a 0x20-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0160",
        "_0x0160",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "CustomSender with a 0x40-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0161",
        "_0x0161",
        "docs/script/sendlog-sink-chain.md#sl-07-family-arms",
        True,
        "0x0161..0x0165 DisplayIdSender: sender display id at +0, text owner +4, text id +8, category +0xA",
    ),
    (
        "MapClientbound",
        "0x0162",
        "_0x0162",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "DisplayIdSender shape 1: body at +0xC, length byte at +0x14",
    ),
    (
        "MapClientbound",
        "0x0163",
        "_0x0163",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "DisplayIdSender with a 0x10-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0164",
        "_0x0164",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "DisplayIdSender with a 0x20-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0165",
        "_0x0165",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "DisplayIdSender with a 0x40-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0166",
        "_0x0166",
        "docs/script/sendlog-sink-chain.md#sl-07-family-arms",
        True,
        "0x0166..0x016A WithoutActor: text owner +0, text id +4, category +6",
    ),
    (
        "MapClientbound",
        "0x0167",
        "_0x0167",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithoutActor shape 1: body at +8, length byte at +0x10",
    ),
    (
        "MapClientbound",
        "0x0168",
        "_0x0168",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithoutActor with a 0x10-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0169",
        "_0x0169",
        "docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithoutActor with a 0x20-byte parameter body",
    ),
    (
        "MapClientbound",
        "0x0179",
        "SetActorStatusAllPacket",
        "docs/net/status-snapshot-input.md#ordered-application-reads",
        False,
        "Twenty u16 status wire ids, one per slot, 40 payload bytes",
    ),
    (
        "MapClientbound",
        "0x018a",
        "_0x018A",
        "docs/net/s2c-018a-current-snapshot.md#payload",
        True,
        "Eight 8-byte values at +0, eight u32 keys at +0x40, signed count byte at +0x60, the message replaces the whole stored map and the count is not clamped",
    ),
    (
        "MapClientbound",
        "0x0190",
        "_0x0190",
        "docs/net/s2c-0190-persistent-consumer.md#record-projection-and-queue",
        False,
        "Each record is persisted by the RaptureElementContainer consumer and queued",
    ),
    (
        "MapClientbound",
        "0x0194",
        "SetGrandCompanyPacket",
        "docs/event/gc-approval-wire-contract.md#allegiance-and-rank-publication",
        False,
        "Four bytes (allegiance, three company ranks) replace PlayerBase +0xED..+0xF0, getters sign-extend them",
    ),
    (
        "MapClientbound",
        "0x0198",
        "SetChocoboNamePacket",
        "docs/net/mount-and-dream-state.md#0x0198-chocobo-name",
        True,
        "NUL-terminated name, scanned without a payload bound, stored in global context element 54, actor id ignored",
    ),
    (
        "MapClientbound",
        "0x019a",
        "SetCompletedAchievementsPacket",
        "docs/script/player-achievement-titles.md#available-title-storage-and-ordering",
        True,
        "128 bytes of completion bits, read most significant bit first at actor initialization",
    ),
    (
        "MapClientbound",
        "0x019b",
        "SetLatestAchievementsPacket",
        "docs/script/player-achievement-titles.md#popup-admission-defer-branch-and-latest-vector",
        True,
        "Eight dwords replace the recent achievement list during initialization",
    ),
    (
        "MapClientbound",
        "0x019c",
        "SetAchievementPointsPacket",
        "xivl-client-structs:docs/trophy-group-native-contract.md",
        True,
        "A dword sets the achievement point total read by _getAchievementPoint, a negative value resets",
    ),
    (
        "MapClientbound",
        "0x019d",
        "SetPlayerTitlePacket",
        "docs/event/player-profile-work-accessors.md#title-and-job-readers",
        True,
        "The title dword is stored at PlayerBase +0xE8 of the addressed actor",
    ),
    (
        "MapClientbound",
        "0x019e",
        "AchievementEarnedPacket",
        "docs/script/player-achievement-titles.md#popup-admission-defer-branch-and-latest-vector",
        True,
        "Achievement id sets the completion bit and calls _onReceiveAchievementId only for admitted ids that are not deferred",
    ),
    (
        "MapClientbound",
        "0x019f",
        "SendAchievementRatePacket",
        "xivl-client-structs:docs/achievement-rate-consumer.md",
        False,
        "Id, progress count and list-step mask are cached, Lua receives id, clamped count and client maximum",
    ),
    (
        "MapClientbound",
        "0x01a0",
        "SetCurrentMountGoobbuePacket",
        "docs/net/mount-and-dream-state.md#0x0197-and-0x01a0-mounting",
        True,
        "One byte, mounts the addressed actor with family 1 and stores the byte at MyPlayer +0x15F for the local player",
    ),
    (
        "MapClientbound",
        "0x01a1",
        "SetHasGoobbuePacket",
        "docs/net/mount-and-dream-state.md#0x0199-and-0x01a1-ownership-bytes",
        True,
        "One byte to MyPlayer +0x160, bit 0 set calls _onGetGoobbue on every such message",
    ),
    (
        "MapClientbound",
        "0x01a2",
        "_0x01A2",
        "docs/event/job-quest-triple-receiver.md#body",
        False,
        "24-byte body: quest actor u32, i32, i8 and eight i8 item arguments for three staged callbacks",
    ),
    (
        "MapClientbound",
        "0x01a4",
        "SetCurrentJobPacket",
        "docs/actor/job-soulstone-state.md#active-state-and-notification",
        False,
        "Job byte stored at PlayerBase +0xF1, _onChangeJob only on change",
    ),
    (
        "MapClientbound",
        "0x01a5",
        "SetPlayerItemStoragePacket",
        "docs/net/armoire-storage-state.md#receiver-and-cache",
        False,
        "32 bytes of stored-item bits rebuild the categorized armoire cache",
    ),
    (
        "MapClientbound",
        "0x01a7",
        "SetPlayerDreamPacket",
        "docs/net/mount-and-dream-state.md#0x01a7-player-dream",
        True,
        "Byte 0 low 6 bits written to element +0xE8 bits 8-13, bytes 0 and 1 reach MyPlayer +0x161/+0x162 only through actor initialization",
    ),
    (
        "MapServerbound",
        "0x0134",
        "AchievementTitleRequestPacket",
        "docs/script/player-achievement-titles.md#native-request-and-incoming-state",
        True,
        "24 bytes: title id, helper result, 16 generated ASCII bytes",
    ),
    (
        "MapServerbound",
        "0x0135",
        "AchievementRateRequestPacket",
        "xivl-client-structs:docs/achievement-rate-consumer.md",
        False,
        "One u32 achievement id, requested when the progress count is not cached",
    ),
    (
        "MapClientbound",
        "0x01c9",
        "_0x01C9",
        "docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "Blacklist add result: byte +0x00 (0 fail, 1 append name at +0x01, 2 retry), handler 0x004CDB60",
    ),
    (
        "MapClientbound",
        "0x01ca",
        "_0x01CA",
        "docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "Blacklist remove result: byte +0x00, name at +0x01, handler 0x004C9FF0",
    ),
    (
        "MapClientbound",
        "0x01cb",
        "_0x01CB",
        "docs/net/friend-and-blacklist-replies.md#clientbound-0x01cb",
        True,
        "Blacklist page: next-state u32, count u32, 0x20-byte names, count not clamped",
    ),
    (
        "MapClientbound",
        "0x01cc",
        "_0x01CC",
        "docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "Friend add result: u64 id, online +0x08, result +0x09, name +0x0A",
    ),
    (
        "MapClientbound",
        "0x01cd",
        "_0x01CD",
        "docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "Friend remove result: byte +0x00, name at +0x01",
    ),
    (
        "MapClientbound",
        "0x01ce",
        "_0x01CE",
        "docs/net/friend-and-blacklist-replies.md#clientbound-0x01ce",
        True,
        "Friend list page: next-state u32, count, 0x28-byte entries of name and u64 id",
    ),
    (
        "MapClientbound",
        "0x01cf",
        "_0x01CF",
        "docs/net/friend-and-ignore-list-rows.md#clientbound-0x01cf",
        True,
        "Online-byte page: next-state u32, count, 0x10-byte entries of id and byte",
    ),
    (
        "MapClientbound",
        "0x01d0",
        "_0x01D0",
        "docs/net/support-desk-exchange.md#replies",
        True,
        "Five 0x80-byte FAQ topic strings",
    ),
    (
        "MapClientbound",
        "0x01d1",
        "_0x01D1",
        "docs/net/support-desk-exchange.md#replies",
        True,
        "Dword at +0x00 and a 0x800-byte body at +0x04, an empty body queues text 0x0F15",
    ),
    (
        "MapClientbound",
        "0x01d2",
        "_0x01D2",
        "docs/net/support-desk-exchange.md#replies",
        True,
        "Five 0x40-byte issue category names",
    ),
    (
        "MapClientbound",
        "0x01d3",
        "_0x01D3",
        "docs/net/support-desk-exchange.md#byte-values",
        True,
        "Byte 1 marks an open call, 2 changes nothing, any other value stops further 0x01D3 requests",
    ),
    (
        "MapClientbound",
        "0x01d4",
        "_0x01D4",
        "docs/net/support-desk-exchange.md#replies",
        True,
        "Header 0x80 bytes then body 0x800 bytes",
    ),
    (
        "MapClientbound",
        "0x01d5",
        "_0x01D5",
        "docs/net/support-desk-exchange.md#byte-values",
        True,
        "Result byte 1 is success (text 0x0F17), any other value text 0x0F16",
    ),
    (
        "MapClientbound",
        "0x01e0",
        "_0x01E0",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#player-search-results-and-completion",
        False,
        "Player search comment stream with big-endian u16 lengths, flag 0x02 completes",
    ),
    (
        "MapServerbound",
        "0x01c9",
        "_0x01C9Handler",
        "docs/net/friend-and-blacklist-edits.md#request-builders",
        True,
        "Add blacklist name: 32-byte name",
    ),
    (
        "MapServerbound",
        "0x01ca",
        "_0x01CAHandler",
        "docs/net/friend-and-blacklist-edits.md#request-builders",
        True,
        "Remove blacklist name: 32-byte name",
    ),
    (
        "MapServerbound",
        "0x01cb",
        "_0x01CBHandler",
        "docs/net/friend-and-blacklist-replies.md#request-producers",
        True,
        "Blacklist page request: state u32 plus 4 unwritten bytes",
    ),
    (
        "MapServerbound",
        "0x01cc",
        "_0x01CCHandler",
        "docs/net/friend-and-blacklist-edits.md#request-builders",
        True,
        "Add friend by name: 32-byte name",
    ),
    (
        "MapServerbound",
        "0x01cd",
        "_0x01CDHandler",
        "docs/net/friend-and-blacklist-edits.md#request-builders",
        True,
        "Remove friend by name: 32-byte name",
    ),
    (
        "MapServerbound",
        "0x01ce",
        "_0x01CEHandler",
        "docs/net/friend-and-blacklist-replies.md#request-producers",
        True,
        "Friend list page request: state u32 plus 4 unwritten bytes",
    ),
    (
        "MapServerbound",
        "0x01cf",
        "_0x01CFHandler",
        "docs/net/friend-and-ignore-list-rows.md#clientbound-0x01cf",
        True,
        "Online-status page request: state u32, sent when the Friend List window opens or for a next page",
    ),
    (
        "MapServerbound",
        "0x01d0",
        "FaqListRequestPacket",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "FAQ topic list request: u32 language",
    ),
    (
        "MapServerbound",
        "0x01d1",
        "FaqBodyRequestPacket",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "FAQ body request: u32 topic index 0 to 4, u32 language",
    ),
    (
        "MapServerbound",
        "0x01d2",
        "GMTicketIssuesRequestPacket",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "Issue category request: u32 language",
    ),
    (
        "MapServerbound",
        "0x01d3",
        "_0x01D3Handler",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "Open-call poll: u32 0, sent after the friend list load and periodically while R+0x15 is nonzero",
    ),
    (
        "MapServerbound",
        "0x01d4",
        "_0x01D4Handler",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "Open-call text request: u32 0, sent only after a 0x01D3 reply of 1",
    ),
    (
        "MapServerbound",
        "0x01d5",
        "GMSupportTicketPacket",
        "docs/net/support-desk-exchange.md#0x01d5-layout",
        True,
        "Language, category (plus 100 in mode 101), 0x80 title at +0x08, 0x800 body at +0x88, 0x888 bytes",
    ),
    (
        "MapServerbound",
        "0x01d6",
        "_0x01D6Handler",
        "docs/net/support-desk-exchange.md#requests",
        True,
        "End call request: u32 0",
    ),
    (
        "MapServerbound",
        "0x01dc",
        "_0x01DC",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#player-search-requests",
        False,
        "Player search profile update: 552 application bytes, zero dword then 0x224-byte record",
    ),
    (
        "MapClientbound",
        "0x00d7",
        "_0x00D7",
        "docs/resource/attribute-resource-and-scene-binding.md#appearance-commands",
        True,
        "Records are u32 value at 8*i and u8 field at 8*i+4 with the count u8 at +0x80, fields 0..27 are written to the appearance bank and the dirty byte is set",
    ),
    (
        "MapClientbound",
        "0x00d0",
        "SetActorSpeedPacket",
        "docs/actor/remote-actor-auto-move.md#0x00d0-speed-list",
        True,
        "Application f32 speed at 8*i and u16 slot at 8*i+4, count byte at +0x80, at most 16 entries are copied",
    ),
    (
        "MapServerbound",
        "0x00cf",
        "CountdownRequestPacket",
        "xivl-client-structs:docs/desktop-state-native-contract.md#text-command-and-countdown",
        True,
        "Application count byte at +0, 64-bit value at +8 (unit not established), 0x20-byte text at +0x10",
    ),
    (
        "MapClientbound",
        "0x0133",
        "GenericDataPacket",
        "docs/event/user-data-receiver.md#direct-native-application-and-input",
        False,
        "0xC0 bytes are copied into a temporary native receiver",
    ),
    (
        "MapClientbound",
        "0x0133",
        "GenericDataPacket",
        "docs/event/user-data-receiver.md#first-tag-and-materialized-arguments",
        False,
        "A first tag of 0x0D takes the [servererror] route instead of the ordinary data callback",
    ),
    (
        "MapClientbound",
        "0x016d",
        "InventoryBeginChangePacket",
        "docs/net/item-transaction-failure-and-ordering.md#payloads-and-record-counts",
        True,
        "Payload u8 at +0 is the update mode",
    ),
    (
        "MapClientbound",
        "0x016d",
        "InventoryBeginChangePacket",
        "docs/net/item-transaction-failure-and-ordering.md#update-mode",
        True,
        "The mode is stored at manager +0x68, the only comparison found in item code is with 2",
    ),
    (
        "MapClientbound",
        "0x0177",
        "SetActorStatusPacket",
        "docs/actor/status-wire-translation.md#producers",
        True,
        "Slot index u8 at message +0x10 and status wire id u16 at message +0x12",
    ),
    (
        "MapClientbound",
        "0x0177",
        "SetActorStatusPacket",
        "docs/actor/status-wire-translation.md#client-and-server-consequences",
        True,
        "Shares the 0x0179 wire id translation and slot array, the client does not range-check the index",
    ),
    (
        "MapClientbound",
        "0x0137",
        "SetActorPropetyPacket",
        "docs/net/work-property-stream.md#out-of-range-input",
        True,
        "A hash, value or target that starts inside the stream length and runs past it is not checked",
    ),
    (
        "MapClientbound",
        "0x0193",
        "_0x0193",
        "docs/net/s2c-0193-native-state.md#handler-arguments-and-stored-words",
        True,
        "Subopcode at message +0x10 and value at +0x14 select timer words (clock plus value, 0xFFFFFFFF stores zero) or the raw ActionCheck word",
    ),
    (
        "MapClientbound",
        "0x01a3",
        "SetCutsceneBookPacket",
        "docs/event/cutscene-replay-state.md#packed-keys",
        False,
        "Bits of payload bytes 9..264 insert keys 110001..112048, dword +0 and byte +8 bits insert further keys",
    ),
    (
        "MapClientbound",
        "0x01a3",
        "SetCutsceneBookPacket",
        "docs/event/cutscene-replay-state.md#incoming-state-producer",
        False,
        "Each packet replaces the key set",
    ),
    (
        "MapServerbound",
        "0x012e",
        "EventUpdatePacket",
        "docs/script/delegate-command-producer.md#refusal-reply",
        False,
        "A refused delegate command is answered by builder 0x0075E670 with a 64-byte block of 0x0F and 63 zero bytes, without running Lua",
    ),
    (
        "MapServerbound",
        "0x012e",
        "EventUpdatePacket",
        "docs/script/delegate-command-producer.md#completion-reply-serializer",
        False,
        "Normal completion serializes the tagged results into a 0x40-byte block",
    ),
    (
        "MapServerbound",
        "0x01dd",
        "_0x01DD",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#player-search-requests",
        False,
        "Application +0 zero, u16 used length at +4, zero at +6, 256-byte tagged filter tail at +8",
    ),
    (
        "MapServerbound",
        "0x01dd",
        "_0x01DD",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#outbound-framing",
        False,
        "Player search tagged filters, 264 application bytes",
    ),
    (
        "MapClientbound",
        "0x01df",
        "_0x01DF",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#player-search-results-and-completion",
        False,
        "Player search rows: token at +0, row count byte at +8, flags at +0x0A, row stride 0x5C",
    ),
    (
        "MapClientbound",
        "0x01df",
        "_0x01DF",
        "xivl-client-structs:docs/search-recruitment-wire-contract.md#two-dispatch-routes",
        False,
        "Application consumer is 0x004C77B0",
    ),
    (
        "MapClientbound",
        "0x0196",
        "SetSpecialEventWorkPacket",
        "docs/event/player-profile-work-accessors.md#work-writer",
        True,
        "Flag byte +1 bits feed work indexes 1..8 and eight words from +2 feed indexes 9..16",
    ),
    (
        "MapClientbound",
        "0x0196",
        "SetSpecialEventWorkPacket",
        "docs/event/player-profile-work-accessors.md#routing",
        True,
        "The handler never receives the message actor id",
    ),
    (
        "MapClientbound",
        "0x0197",
        "SetCurrentMountChocoboPacket",
        "docs/net/mount-and-dream-state.md#payloads",
        True,
        "u32 rental expiry at +0, u8 rental minutes at +4, u8 mount grade at +5",
    ),
    (
        "MapClientbound",
        "0x0197",
        "SetCurrentMountChocoboPacket",
        "docs/net/mount-and-dream-state.md#routing",
        True,
        "LuaActorImpl slot 67 builds ChocoboReceiver",
    ),
    (
        "MapClientbound",
        "0x0197",
        "SetCurrentMountChocoboPacket",
        "docs/net/mount-and-dream-state.md#0x0197-and-0x01a0-mounting",
        True,
        "The addressed actor receives main state 15",
    ),
    (
        "MapClientbound",
        "0x0199",
        "SetHasChocoboPacket",
        "docs/net/mount-and-dream-state.md#0x0199-and-0x01a1-ownership-bytes",
        True,
        "One byte, company chocobo grade stored at MyPlayer +0x15E",
    ),
    (
        "MapClientbound",
        "0x0199",
        "SetHasChocoboPacket",
        "docs/net/mount-and-dream-state.md#routing",
        True,
        "LuaActorImpl slot 68 builds ChocoboGradeReceiver",
    ),
    (
        "MapClientbound",
        "0x01d6",
        "_0x01D6",
        "docs/net/support-desk-exchange.md#byte-values",
        True,
        "Result byte 1 clears the open-call bytes and zeroes the 0x880-byte record, any other value has no effect there",
    ),
    (
        "MapClientbound",
        "0x01d6",
        "_0x01D6",
        "docs/net/support-desk-exchange.md#what-the-windows-do-with-the-replies",
        True,
        "The information window advances for any result byte",
    ),
    (
        "MapClientbound",
        "0x0005",
        "SetMapPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/resource/setmap-layout-and-actor-inputs.md#character-cap",
        True,
        "The +8 u8 is a character cap published before the region test, so a SetMap that stages nothing still publishes it. The appearance store scheduler keeps the N nearest counted actors to a reference point with height counted double, with exceptions for linked actors, an always-kept actor and two client gates, and returns the offered appearance only for kept actors. That the reference actor is the local player is INFERRED",
    ),
    (
        "MapClientbound",
        "0x018a",
        "_0x018A",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/s2c-018a-current-snapshot.md#keys-and-values",
        True,
        "The two value dwords are one u64 group id, the 0x017C header field at +0x28, and the u32 key is the number Lua passes to the current-group getters. This supersedes the opaque u64 component wording of the consumer trace",
    ),
    (
        "MapClientbound",
        "0x0190",
        "_0x0190",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/resolved-payload-fields.md#map-s2c-0x0190-work-block",
        True,
        "+0x00 is a u64 item id used as the lookup key, +0x08 is the 64-byte normalItemWork._sync block and +0x48..+0x67 is not read. The record is staged until the 0x0191 end step, writes the block only for an item id that already has a client work object and does not raise _onUpdateWork. This supersedes the neutral header and unresolved field_semantics wording of the route record",
    ),
    (
        "MapClientbound",
        "0x0166",
        "_0x0166",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/script/sendlog-sink-chain.md#sl-06-parameters",
        True,
        "WithoutActor shape 0 with no parameter body",
    ),
    (
        "MapClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/named-group-apply-and-chat-type.md#record-fields-the-client-reads",
        True,
        "Records of 0x40 bytes: u64 group id +0x00, u32 type +0x08, i32 name id +0x0C, four u32 chat tokens +0x10, NUL-terminated name +0x20",
    ),
    (
        "MapClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/named-group-apply-and-chat-type.md#apply",
        True,
        "A record for an unknown group inserts it with the local player as its only member. For a stored group it zeroes the occupancy pair and, only if the name text differs, updates the name and name id, leaving type and chat tokens unchanged",
    ),
    (
        "MapClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/named-group-record-routes.md#routes",
        True,
        "A signed count byte at +0x200, and a count not above 0 reads no record. That eight record positions precede it is INFERRED",
    ),
    (
        "MapClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/client-message-limits.md#0x0189-record-count",
        True,
        "The count byte has no upper clamp",
    ),
    (
        "MapClientbound",
        "0x0188",
        "CreateNamedGroup",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/named-group-record-routes.md#routes",
        True,
        "The payload is passed to the same record reader 0x006CC390 that 0x0189 calls per record, with no record loop. That the payload is one record of the 0x0189 layout is INFERRED",
    ),
    (
        "MapClientbound",
        "0x017a",
        "SynchGroupWorkValuesPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/client-message-limits.md#0x017a-group-work-stream",
        True,
        "The payload is the group id, a u8 stream length at +0x08 and the property stream from +0x09. A group id not in the client store skips the whole stream. For a known group, a zero length or a property hash not in the group's work context calls the invalid parameter routine",
    ),
    (
        "LobbyClientbound",
        "0x0002",
        "Error",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-reply-error-classification.md#error-reply-to-the-operation",
        True,
        "While operation state +0x10 is 2, reply handler 0x00DAD8F0 sends opcode 2 to operation slot 2, which is 0x00DAD7B0 in the lobby login, service login, character and game login tables. It continues only when application +0x00 equals operation +0x0C, then passes errorCode +0x08, status +0x0C, u16 textId +0x10 and the message string +0x14 to the operation callback. This supersedes the no-consumer reading of the opcode bounds page",
    ),
    (
        "LobbyClientbound",
        "0x01f5",
        "_0x01F5",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/resolved-payload-fields.md#lobby-s2c-0x01f5",
        True,
        "Login reply, not the lobby error opcode: sequence u32 +0x00, ticket u32 +0x04, port u16 +0x0A and host string +0x0C. 0x00DA9EC0 takes its success call only with a nonzero ticket and a nonempty host, and 0x004E2850 tests only the opcode and stores host and port for a later dial, with the lobby identity of its queue INFERRED",
    ),
    (
        "LobbyClientbound",
        "0x000c",
        "AccountListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-service-account-list.md#clientbound-0x000c",
        True,
        "Service account list: u8 +0x08 with bits 1 to 7 all zero clears the stored list, u8 count +0x09, u8 region +0x0A, u8 +0x0B kept with no reader traced, 0x48-byte records at +0x10 with u32 account id +0x00, u8 +0x04 echoed in c2s 0x0003 and NUL-terminated account name +0x08",
    ),
    (
        "LobbyClientbound",
        "0x000c",
        "AccountListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-service-account-list.md#region-byte",
        True,
        "The region byte replaces the client region setting",
    ),
    (
        "LobbyClientbound",
        "0x000d",
        "CharacterListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-character-appearance-string.md#record-bytes-0x19-to-0x4f",
        True,
        "Character list: in the first record window, application flag byte +0x19, u32 _zoneParam row key +0x1C, name[32] +0x20, world name[16] +0x40 and a base64 appearance string from +0x50",
    ),
    (
        "LobbyClientbound",
        "0x000d",
        "CharacterListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-delete-list-refresh.md#the-reply-rebuilds-both-lists",
        True,
        "u8 +0x08 with bits 1 to 7 all zero clears the roster",
    ),
    (
        "LobbyClientbound",
        "0x000d",
        "CharacterListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-world-list-records.md#delivery-and-order",
        True,
        "A set bit 0 of the +0x08 flags marks the final chunk and delivers the lists",
    ),
    (
        "LobbyClientbound",
        "0x000d",
        "CharacterListPacket",
        "xivl-client-structs:manifests/lobby_character_list_projection.json",
        True,
        "Record windows have stride 0x1D0 from the start of the application",
    ),
    (
        "LobbyClientbound",
        "0x000e",
        "CharaCreatorPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-character-operation.md#layout",
        True,
        "Character operation reply: sequence u32 +0x00 logged only, record count u8 +0x09 where zero skips record handling, action u16 +0x0A and one 0x1D0-byte character record read at +0x10",
    ),
    (
        "LobbyClientbound",
        "0x000f",
        "SelectCharacterConfirmPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-game-login-handoff.md#fields",
        True,
        "Game login reply: u32 +0x08, logged by the client as ticketId, port u16 +0x56 and host from +0x58 up to 0x20 bytes",
    ),
    (
        "LobbyClientbound",
        "0x000f",
        "SelectCharacterConfirmPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-game-login-handoff.md#dialling",
        True,
        "Host and port dial the zone and chat connections, some pairs build no chat connection, and a nonzero +0x08 value is formatted as decimal text for each connection",
    ),
    (
        "LobbyClientbound",
        "0x000f",
        "SelectCharacterConfirmPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-game-login-handoff.md#what-the-first-outbound-records-carry-back",
        True,
        "Each connection sends that decimal text in its type 1 setup record",
    ),
    (
        "LobbyClientbound",
        "0x0015",
        "WorldListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-world-list-records.md#world-record",
        True,
        "World list: u8 flags +0x08, u8 count +0x09, 0x50-byte records at +0x10 with u16 world id +0x00, u8 duplicate key +0x02, u8 row disable bits +0x03, u32 sort key +0x04 and NUL-terminated name +0x10",
    ),
    (
        "LobbyClientbound",
        "0x0016",
        "ImportListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-world-list-records.md#import-record",
        True,
        "Name import list: u8 flags +0x08, u8 count +0x09, 0x28-byte records at +0x10 with u8 duplicate key at record +0x04 and NUL-terminated list item text at record +0x08",
    ),
    (
        "LobbyClientbound",
        "0x0017",
        "RetainerListPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/retainer-lobby-record-consumers.md#parser-and-distribution",
        True,
        "Retainer records: u8 flags +0x08 where mask 0xFE zero clears, u8 count +0x09, u16 +0x10 and 48-byte records at +0x1C, upserted into the character slot whose +0x04 matches record dword +0x04, keyed by record byte +0x08. A zero in either is rejected",
    ),
    (
        "LobbyServerbound",
        "0x0003",
        "_0x0003Handler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-service-account-list.md#serverbound-0x0003",
        True,
        "+0x08 is account record byte +0x04 from s2c 0x000C, +0x09 is 0x11 and +0x0C is the chosen service account id",
    ),
    (
        "LobbyServerbound",
        "0x0005",
        "SessionPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-service-account-list.md#serverbound-0x0005",
        True,
        "The texts are the launch SESSION_ID at +0x10 in 64 bytes, the game version at +0x50 in 32 bytes and the executable identity text from its embedded signature at +0x70 in 32 bytes",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-character-operation.md#action-codes",
        True,
        "The u8 action is 1 reserve name, 2 make, 3 rename character, 4 delete, 6 rename retainer",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-character-operation.md#request-fields",
        True,
        "The action byte is at application +0x11",
    ),
    (
        "LobbyServerbound",
        "0x000b",
        "CharacterModifyPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/lobby-character-operation.md#make-is-segmented",
        True,
        "Make is sent in parts, with bit 0x80 of the action set while more of the string remains",
    ),
    (
        "LobbyServerbound",
        "0x000f",
        "_0x000FHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/retainer-lobby-record-consumers.md#working-snapshot-and-local-result",
        True,
        "On a conditional path the state blocks come from a 0x90-byte result built by FUN_00DADA30 from the retainer working snapshot, grouping records by character key into up to eight slots and accepting index bytes 1 to 9, each with status 3 or 5 from record flag mask 0x0002",
    ),
    (
        "LobbyServerbound",
        "0x000f",
        "_0x000FHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/retainer-lobby-record-consumers.md#snapshot-clone-and-command-construction",
        True,
        "The encoder writes that result on the successful-return path. Transmission is not proved",
    ),
    (
        "WorldClientbound",
        "0x0001",
        "_0x0001",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "The Chat Down dispatcher maps 0x0001 to slot 2. It covers 0x0001, 0x0002, 0x0064, 0x00C8..0x00CB and 0x0190 at slots 2 to 9, and 0x0003 takes the default case",
    ),
    (
        "WorldClientbound",
        "0x0003",
        "SendMessagePacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-connection-lifecycle.md#two-numbering-spaces",
        True,
        "On the chat connection, game opcode 0x0003 has no client effect: the Chat Down dispatcher takes its default case and the router ignores it",
    ),
    (
        "WorldClientbound",
        "0x017a",
        "SynchGroupWorkValuesPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x017a",
        "SynchGroupWorkValuesPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x017c",
        "GroupHeaderPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x017c",
        "GroupHeaderPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x017d",
        "GroupMembersBeginPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x017d",
        "GroupMembersBeginPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x017e",
        "GroupMembersEndPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x017e",
        "GroupMembersEndPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x017f",
        "GroupMembersX08Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x017f",
        "GroupMembersX08Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x0180",
        "GroupMembersX16Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x0180",
        "GroupMembersX16Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x0181",
        "GroupMembersX32Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x0181",
        "GroupMembersX32Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x0182",
        "GroupMembersX64Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x0182",
        "GroupMembersX64Packet",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x0188",
        "CreateNamedGroup",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x0188",
        "CreateNamedGroup",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#opcodes-and-slots",
        True,
        "No Chat-lane consumer found: the opcode is outside the eight Chat Down dispatcher values and the Chat router range",
    ),
    (
        "WorldClientbound",
        "0x0189",
        "CreateNamedGroupMultiple",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/receive-dispatch-ranges.md#receive-dispatcher-ranges",
        True,
        "The Zone switch at 0x004DC690 has a dedicated handler for this opcode",
    ),
    (
        "WorldServerbound",
        "0x0133",
        "GroupWorkUpdatePacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/chat-clientbound-opcodes.md#chat-up",
        True,
        "Lower bound from static references: Chat Up sends only 0x0002, 0x00C8, 0x00C9 and 0x012C, so no Chat producer of 0x0133 is known",
    ),
    (
        "WorldServerbound",
        "0x0133",
        "GroupWorkUpdatePacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/client-update-requests.md#send-gate-shared-by-the-four",
        True,
        "The native 0x0133 builder 0x0075E950 submits to the Zone sink",
    ),
    (
        "MapServerbound",
        "0x0002",
        "_0x0002Handler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/session-control-opcodes.md#second-record-byte-set",
        True,
        "The 16 bytes at application +0x04 come from the NetworkModule +0x254 string, set to the USERNAME environment value or client on the second s2c 0x0004 of a pair, after which module state 4 sends 0x0002 again. Application +0x14..+0x17 are not written by the builder. This supersedes the unproved source-string wording of the retained contract",
    ),
    (
        "MapServerbound",
        "0x0002",
        "_0x0002Handler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/session-reload-handshake.md#initial-login",
        True,
        "That string is empty at login",
    ),
    (
        "MapServerbound",
        "0x01c9",
        "_0x01C9Handler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#command-slot",
        True,
        "Add blacklist name, called from the blacklist window handler 0x004CB0D0 on value 0x1F",
    ),
    (
        "MapServerbound",
        "0x01c9",
        "_0x01C9Handler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "s2c 0x01c9 carries the result",
    ),
    (
        "MapServerbound",
        "0x01ca",
        "_0x01CAHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#command-slot",
        True,
        "Remove blacklist name, called from the blacklist window handler 0x004CB0D0 on value 0x15",
    ),
    (
        "MapServerbound",
        "0x01ca",
        "_0x01CAHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "s2c 0x01ca carries the result",
    ),
    (
        "MapServerbound",
        "0x01cc",
        "_0x01CCHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#command-slot",
        True,
        "Add friend by name, called from the friend window handler 0x004CBFF0 on value 0x1F",
    ),
    (
        "MapServerbound",
        "0x01cc",
        "_0x01CCHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "s2c 0x01cc carries the result",
    ),
    (
        "MapServerbound",
        "0x01cd",
        "_0x01CDHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#command-slot",
        True,
        "Remove friend by name, called from the friend window handler 0x004CBFF0 on Button_Add value 0x15",
    ),
    (
        "MapServerbound",
        "0x01cd",
        "_0x01CDHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-edits.md#clientbound-results",
        True,
        "s2c 0x01cd carries the result",
    ),
    (
        "MapServerbound",
        "0x01cf",
        "_0x01CFHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-ignore-list-rows.md#clientbound-0x01cf",
        True,
        "The only callers of 0x004B7EF0 are the s2c 0x01CF handler 0x004C3DE0 for a next page and the friend list window entry handler",
    ),
    (
        "MapServerbound",
        "0x01cb",
        "_0x01CBHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-replies.md#clientbound-0x01cb",
        True,
        "The s2c 0x01CB reply appends 0x20-byte name entries to the blacklist at R+0xC4C",
    ),
    (
        "MapServerbound",
        "0x01ce",
        "_0x01CEHandler",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/friend-and-blacklist-replies.md#clientbound-0x01ce",
        True,
        "The s2c 0x01CE reply carries 0x28-byte entries with a name and a u64 id that are inserted into the friend map",
    ),
    (
        "MapServerbound",
        "0x01d2",
        "GMTicketIssuesRequestPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/support-desk-exchange.md#windows",
        True,
        "Sent by the entry 8 support desk window handler, whose GM call window name is INFERRED",
    ),
    (
        "MapServerbound",
        "0x01d2",
        "GMTicketIssuesRequestPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/support-desk-exchange.md#replies",
        True,
        "The s2c 0x01D2 reply is five 0x40-byte category names",
    ),
    (
        "MapServerbound",
        "0x01d5",
        "GMSupportTicketPacket",
        "xivl-decomp@d18c68256aefae17ccee4bbd4d76ff9f7ed6df27:docs/net/support-desk-exchange.md#requests",
        True,
        "Support desk ticket submission sent by the entry 8 window handler 0x004C2A20 when Button_Send is 0x15, not a mail message",
    ),
]

_NET = f"xivl-decomp@{SLOT_PAGE_COMMIT}:docs/net/"
_ZONE_DOWN = _NET + "zone-down-callback-implementers.md"
_LOBBY_CHAT = _NET + "lobby-chat-slot-only-opcodes.md"
_SEND_GATE = _NET + "zone-up-send-gate.md"
_SESSION = _NET + "session-control-opcodes.md"
_CHAT_RECORDS = _NET + "chat-clientbound-records.md"
_FERRY = _NET + "ferry-scene-notice-producer.md"
_GATE_REJECT = (
    "with AL=0 until manager state 3, and a rejected record is not queued or "
    "replayed at this layer"
)
_UP_VIEW = (
    "the accessor family is a view of Zone Up packets under construction and does "
    "not indicate a Zone Down consumer"
)

# opcode: (callback slot, stub VA, compare-scan fact or None)
ZONE_DOWN_INERT_SLOTS = {
    0x00D2: (26, "0x00DB8670", None),
    0x012C: (
        46,
        "0x00DB87B0",
        "The cmp word [reg+2] sites that carry 0x012C are 0x00DC163E in the typed "
        "accessor family and 0x00E4092E in an unreferenced accessor beside the chat "
        f"dispatcher. INFERRED: {_UP_VIEW}",
    ),
    0x0147: (67, "0x00DB8900", None),
    0x0171: (109, "0x00DB8BA0", None),
    0x0172: (110, "0x00DB8BB0", None),
    0x0173: (111, "0x00DB8BC0", None),
    0x0174: (112, "0x00DB8BD0", None),
    0x018C: (135, "0x00DB8D40", None),
    0x01C2: (
        164,
        "0x00DB8F10",
        "The one cmp word [reg+2] site that carries 0x01C2 is 0x00DC177E in the "
        f"typed accessor family. INFERRED: {_UP_VIEW}",
    ),
    0x01F4: (
        196,
        "0x00DB9110",
        "The cmp word [reg+2] sites that carry 0x01F4 are the lobby accessor "
        "0x00DA445E and 0x00DC1B3E in the typed accessor family. INFERRED: lobby "
        f"code is a different opcode namespace, and {_UP_VIEW}",
    ),
    0x01F5: (
        197,
        "0x00DB9120",
        "The compares that carry 0x01F5 are 0x004E2BDE in the lobby pump 0x004E2850, "
        "the lobby accessor 0x00DA447E, cmp eax at 0x00DA9ED7 in lobby code and "
        "0x00DC1B5E in the typed accessor family. INFERRED: lobby code is a "
        f"different opcode namespace, and {_UP_VIEW}",
    ),
    0x01F6: (
        198,
        "0x00DB9130",
        "The one cmp word [reg+2] site that carries 0x01F6 is the lobby accessor "
        "0x00DA449E, and the typed accessor family has no 0x01F6 member. INFERRED: "
        "lobby code is a different opcode namespace and says nothing about Zone Down",
    ),
}
# The element receivers were read only for the opcodes inside their ranges.
_ELEMENT_RECEIVER_RANGE = {
    0x00D2,
    0x012C,
    0x0147,
    0x0171,
    0x0172,
    0x0173,
    0x0174,
    0x018C,
}
for _opcode, (_slot, _stub, _compares) in ZONE_DOWN_INERT_SLOTS.items():
    _row = ("MapClientbound", f"0x{_opcode:04x}", f"_0x{_opcode:04X}")
    _receivers = (
        ", and the default or exit of the element receivers 0x004D8860, 0x0058CCA0 "
        "and 0x0059CED0"
        if _opcode in _ELEMENT_RECEIVER_RANGE
        else ""
    )
    PAGE_CITATIONS.append(
        (
            *_row,
            f"{_ZONE_DOWN}#dispatcher-cases-for-the-twelve-opcodes",
            True,
            f"Callback slot {_slot} target {_stub} is the three bytes ret 0Ch in both "
            "the Dummy and Interface vtables, with no other reference and no call or "
            "jump into the stub block",
        )
    )
    PAGE_CITATIONS.append(
        (
            *_row,
            f"{_ZONE_DOWN}#interpretation",
            True,
            "ZoneProtoDownDummyCallback is the only class found that implements the "
            "Zone Down callback interface, exhaustive for classes with RTTI and for "
            "static writers of the two vtables. INFERRED: the opcode is inert on Zone "
            "Down. It reaches the common exit 0x004DD3A9 in 0x004DC690 and the reject "
            f"path in 0x004CE190{_receivers}, and no payload byte is read on any path "
            "found, which is a static lower bound",
        )
    )
    if _opcode in (0x00D2, 0x0147):
        PAGE_CITATIONS.append(
            (
                *_row,
                f"{_ZONE_DOWN}#consequences-for-a-server-or-client-implementation",
                True,
                "No instruction in the client reads this payload, so a field layout "
                "cannot be recovered from the client and needs capture evidence",
            )
        )
    if _compares:
        PAGE_CITATIONS.append(
            (*_row, f"{_ZONE_DOWN}#opcode-compare-scan", True, _compares)
        )

_LOBBY_MAP_MISS = (
    "INFERRED: no payload reader, and not inert. The record misses the reply map and "
    "is offered to the registered operations, where the first one in map order whose "
    "state is 2 takes its default arm, ends in state 4 and has its map node erased. "
    "The effect does not depend on the payload, and with no operation in state 2 "
    "nothing changes"
)
_CHAT_INERT = (
    "fails the opcode 2 compare at 0x00DB44C7 in the pump 0x00DB4460, takes the "
    "default of the router 0x004D8D10 and is released, with no payload byte read and "
    "no state change"
)
PAGE_CITATIONS += [
    (
        "LobbyClientbound",
        "0x0001",
        "_0x0001",
        f"{_LOBBY_CHAT}#lobby-down-dispatcher",
        True,
        "Slot 2 target 0x00DA2CE0 is ret 0xC in both vtables that carry the interface, "
        "and the one direct caller of the dispatcher, at 0x00DAB241, installs the "
        "LobbyProtoDownDummyCallback table 0x01128468",
    ),
    (
        "LobbyClientbound",
        "0x0001",
        "_0x0001",
        f"{_LOBBY_CHAT}#interpretation",
        True,
        _LOBBY_MAP_MISS,
    ),
    (
        "LobbyClientbound",
        "0x01f4",
        "_0x01F4",
        f"{_LOBBY_CHAT}#lobby-down-dispatcher",
        True,
        "The arm at 0x00DA426D calls slot 12. Its target 0x00DA2D80 is ret 0xC in "
        "both vtables that carry the interface, and the one direct caller of the "
        "dispatcher, at 0x00DAB241, installs the LobbyProtoDownDummyCallback table "
        "0x01128468",
    ),
    (
        "LobbyClientbound",
        "0x01f4",
        "_0x01F4",
        f"{_LOBBY_CHAT}#interpretation",
        True,
        _LOBBY_MAP_MISS,
    ),
    (
        "LobbyClientbound",
        "0x0002",
        "Error",
        f"{_LOBBY_CHAT}#lobby-down-0x0002",
        True,
        "The route is the opcode 2 branch of 0x00DAD8F0, whose only reference is the "
        "map-miss walk call at 0x00DA6C65. It calls operation vtable +8, 0x00DAD7B0, "
        "which compares the dword at payload +0 with operation +0xC. On a match it "
        "reads the dwords at payload +8 and +0xC and the word at +0x10, calls slot 2 "
        "of the object at operation +0x34 and writes state 4. A mismatch moves to the "
        "next operation",
    ),
    (
        "WorldClientbound",
        "0x0001",
        "_0x0001",
        f"{_LOBBY_CHAT}#interpretation",
        True,
        "INFERRED: inert on receive. The record reaches the ret 0xC stub 0x00E3FE10 "
        f"in slot 2, {_CHAT_INERT}",
    ),
    (
        "WorldClientbound",
        "0x0064",
        "_0x0064",
        f"{_LOBBY_CHAT}#interpretation",
        True,
        "INFERRED: inert on receive. The record reaches the ret 0xC stub 0x00E3FE30 "
        f"in slot 4, {_CHAT_INERT}",
    ),
    (
        "WorldClientbound",
        "0x0190",
        "_0x0190",
        f"{_LOBBY_CHAT}#interpretation",
        True,
        "INFERRED: inert on receive. The record reaches the ret 0xC stub 0x00E3FE80 "
        f"in slot 9, {_CHAT_INERT}",
    ),
    (
        "WorldClientbound",
        "0x00ca",
        "_0x00CA",
        f"{_CHAT_RECORDS}#0x00ca-tell-not-delivered",
        True,
        "Router case 0x004D8EE9 copies a NUL-terminated string from application +0x00 "
        "and does not read it after the copy. 0x004C80B0 queues text id 0x040F "
        "whatever the record holds, so the application needs a NUL and the line does "
        "not name the target. No length is received or checked. MEASURED: row 1039 of "
        "xtx/_text_ui says the recipient of a tell could not be found",
    ),
    (
        "WorldClientbound",
        "0x00cb",
        "_0x00CB",
        f"{_CHAT_RECORDS}#0x00cb-line-with-a-display-type",
        True,
        "Router case 0x004D8DF7 reads a u16 display type at application +0x00, where "
        "zero is replaced by 3, a NUL-terminated sender name at +0x04 and a "
        "NUL-terminated message at +0x24. The two bytes at +0x02 are not read and no "
        "length is received or checked. The line is stored through 0x004D8560, which "
        "drops it when the name is in the blacklist",
    ),
    (
        "WorldServerbound",
        "0x012c",
        "_0x012C",
        f"{_LOBBY_CHAT}#chat-up-senders",
        True,
        "0x004DF9A0 is referenced only by the jump at 0x004D6D7A in thunk 0x004D6D70, "
        "which has no direct reference and no raw pointer, so this sender body has no "
        "static caller chain. A run-time computed call into the thunk is not excluded",
    ),
    (
        "MapClientbound",
        "0x0002",
        "_0x02Packet",
        f"{_SEND_GATE}#state-3-on-receive",
        True,
        "0x00DAE520 stores manager state 3 at 0x00DAE58E when the dequeued message has "
        "header word +2 equal to 2, with no test of the current state, and the pump "
        "sends the c2s 0x0006 record at 0x004E230A in the same pass. INFERRED: this "
        "record is the reply that opens the zone up send gate, and until it arrives "
        "the client submits no game message other than c2s 0x0002",
    ),
    (
        "MapClientbound",
        "0x0004",
        "_0x0004",
        f"{_SESSION}#path-of-a-record",
        True,
        "Callback slot 5 target 0x00DB8520 is the single instruction ret 0xC",
    ),
    (
        "MapClientbound",
        "0x0004",
        "_0x0004",
        f"{_SESSION}#two-receivers-per-record",
        True,
        "The application handler is the 0x004DC690 arm at 0x004DCD4C, and the loop "
        "arm in 0x004E20A0 is the default that only releases the record. 0x0004 is "
        "the one opcode that passes a closed dispatcher gate. No application byte is "
        "read and no application size is checked. This supersedes the "
        "dispatch_boundary wording that no application handler is identified",
    ),
    (
        "MapClientbound",
        "0x000e",
        "LogoutPacket",
        f"{_SESSION}#path-of-a-record",
        True,
        "Callback slot 15 target 0x00DB85C0 is the single instruction ret 0xC",
    ),
    (
        "MapClientbound",
        "0x000e",
        "LogoutPacket",
        f"{_SESSION}#two-receivers-per-record",
        True,
        "Dispatcher arm 0x004DCC65 in 0x004DC690 and loop arm 0x004E2311 in "
        "0x004E20A0, shared with 0x0011. Neither reads the record size or an "
        "application byte, and the loop arm still runs when the dispatcher gate is "
        "closed",
    ),
    (
        "MapClientbound",
        "0x0011",
        "QuitPacket",
        f"{_SESSION}#path-of-a-record",
        True,
        "Callback slot 18 target 0x00DB85F0 is the single instruction ret 0xC",
    ),
    (
        "MapClientbound",
        "0x0011",
        "QuitPacket",
        f"{_SESSION}#two-receivers-per-record",
        True,
        "Dispatcher arm 0x004DCC92 in 0x004DC690 and loop arm 0x004E2311 in "
        "0x004E20A0, shared with 0x000E. Neither reads the record size or an "
        "application byte, and the loop arm still runs when the dispatcher gate is "
        "closed",
    ),
    (
        "MapClientbound",
        "0x0011",
        "QuitPacket",
        f"{_SESSION}#loop-arm-and-serverbound-0x0004",
        True,
        "The shared loop arm writes 1 to NetworkModule byte +0x3B0 and sends c2s "
        "0x0004 while the zone connection state is 3, and the next pass tears the "
        "link down instead of receiving",
    ),
    (
        "MapServerbound",
        "0x0001",
        "PingPacket",
        f"{_SEND_GATE}#interpretation",
        True,
        "The (1, 0x28) record is sent at 0x004E24E7 through 0x004DD660. INFERRED: the "
        f"sink 0x00DAE010 rejects it {_GATE_REJECT}",
    ),
    (
        "MapServerbound",
        "0x0002",
        "_0x0002Handler",
        f"{_SEND_GATE}#the-sink-0x00dae010",
        True,
        "The sink 0x00DAE010 admits only a record whose first dword is 2 while the "
        "manager state is 1 or 2, does not check its size, and stores state 2 at "
        "0x00DAE17D after the submit without testing the submit result. In state 3 "
        "every record is submitted and in any other state none is",
    ),
    (
        "MapServerbound",
        "0x0002",
        "_0x0002Handler",
        f"{_SEND_GATE}#producers-of-a-value-2-record",
        True,
        "The 0x004E3348 send stores owner +0x250 = 5 only on nonzero AL and changes "
        "nothing on zero AL. INFERRED: the request is offered again on each pass until "
        "the sink accepts it, no resend after a submitted record was found, the reply "
        "that opens the send path is clientbound 0x0002, and the 0x00DAE1E0 producer "
        "is statically unreachable because no nonzero writer of manager byte +0x90 "
        "was found. This narrows the response policy and next_static_edge wording of "
        "the route record",
    ),
    (
        "MapServerbound",
        "0x0003",
        "ChatMessagePacket",
        f"{_SEND_GATE}#interpretation",
        True,
        "The (3, 0x230) record is sent at 0x004E048B with the pair {0, 0}. INFERRED: "
        f"the sink 0x00DAE010 rejects it {_GATE_REJECT}",
    ),
    (
        "MapServerbound",
        "0x0004",
        "_0x0004",
        f"{_SESSION}#loop-arm-and-serverbound-0x0004",
        True,
        "Reply to a received s2c 0x000E or 0x0011, built by the shared loop arm "
        "0x004E2311 of 0x004E20A0: opcode 4, size 0x18, application u32 at +0x00 is 0 "
        "and the u32 at +0x04 is not written, send key {4, 0} at 0x004E235E. It is "
        "sent only while the zone connection state is 3, and the next pass tears the "
        "link down. This supersedes the tick-driven state transition role",
    ),
    (
        "MapServerbound",
        "0x0004",
        "_0x0004",
        f"{_SEND_GATE}#interpretation",
        True,
        "INFERRED: the sink 0x00DAE010 rejects the (4, 0x18) record sent at "
        f"0x004E235E {_GATE_REJECT}",
    ),
    (
        "MapServerbound",
        "0x0006",
        "LangaugeCodePacket",
        f"{_SESSION}#serverbound-0x0006",
        True,
        "Two senders build the same record of size 0x18 with send key {0, 0}: the "
        "loop arm of 0x004E20A0 on a received s2c 0x0002, with the language dword from "
        "NetworkModule +0x230, and 0x004E0290, whose one caller is 0x004B3812 in 0x004B37F0. "
        "INFERRED: 0x004B37F0 applies a language change and reports it, and its "
        "run-time caller is not established",
    ),
    (
        "MapServerbound",
        "0x0006",
        "LangaugeCodePacket",
        f"{_SEND_GATE}#interpretation",
        True,
        "INFERRED: the loop arm send at 0x004E230A passes the sink 0x00DAE010 because "
        "state 3 is stored earlier in the same pump pass, while the sink rejects the "
        f"0x004E0290 send at 0x004E02EC {_GATE_REJECT}",
    ),
    (
        "MapServerbound",
        "0x00ce",
        "_0x00CEHandler",
        f"{_FERRY}#0x00ce-record-layout",
        True,
        "40-byte body: u32 selector at +0x00, a 32-byte zero-filled CutScene name at "
        "+0x04 with at most 31 bytes copied, and four bytes at +0x24 that neither "
        "constructor writes. The selector is 0 from the _play adapter through "
        "0x0076D610, and from 0x00763DC0 it is 2 when the CutScene skip byte is zero "
        "and 1 when it is nonzero",
    ),
    (
        "MapServerbound",
        "0x00d0",
        "_0x00d0",
        f"{_FERRY}#conditional-0x00d0-vector",
        True,
        "0x00763DC0 sends this record after 0x00CE only when its third argument byte "
        "is nonzero. The record size is 0x110 and the application is exactly 0x100 "
        "bytes, 64 dwords with zero padding after the selected entries and no count "
        "field, sent even when no entry was selected. That the dwords are actor ids "
        "is INFERRED. This supersedes the bulk snapshot role",
    ),
]


def apply_page_citations(top: dict) -> int:
    """Append each client page citation to its row."""
    for bucket, opcode_hex, name, page, static, fact in PAGE_CITATIONS:
        rows = [
            row
            for row in top["lists"][bucket]
            if row["opcodeHex"] == opcode_hex and row.get("name") == name
        ]
        if len(rows) != 1:
            raise ValueError(f"page citation requires one {bucket} {opcode_hex} {name}")
        if page.startswith("docs/"):
            page = f"xivl-decomp@{PAGE_CITATION_COMMIT}:{page}"
        token = f"static_page_fact={fact}; evidence={page}"
        if static:
            token += "; evidence_tier=STATIC"
        rows[0]["notes"] = append_note_token(rows[0].get("notes", ""), token)
    return len(PAGE_CITATIONS)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    catalog = json.loads(OPCODES_PATH.read_text(encoding="utf-8"))
    top = catalog[0]

    scrubbed = 0
    localized = 0
    removed_external = 0
    for bucket, entries in top["lists"].items():
        for entry in entries:
            restore_layout_fragments(bucket, entry)
            # Remove the generated contract suffix before other producers append
            # their evidence tokens; otherwise the next pass would discard them.
            entry["notes"] = entry.get("notes", "").split("; retained_contract=", 1)[0]
            notes, removed = scrub_emulator_notes(entry.get("notes", ""))
            if removed:
                entry["notes"] = notes
                scrubbed += removed
            did_localize, did_remove = localize_decomp_anchor_evidence(entry)
            localized += did_localize
            removed_external += did_remove
    print(f"Removed {scrubbed} unsupported emulator note fragments")
    print(f"Localized {localized} decomp-anchor citations")
    print(f"Removed {removed_external} unsupported external decomp-anchor citations")

    warned = 0
    if top["description"] == EXPECTED_TOP_DESC:
        print("Top-level description matches the expected baseline")
    else:
        print("WARN: top-level description drifted from the expected baseline")
        warned += 1

    applied = 0
    skipped = 0
    for bucket, opcode_hex, name, expected_old, new_notes in OVERRIDES:
        found = False
        accepted_names = (name,) + NAME_OVERRIDE_PRIOR_ALIASES.get(
            (bucket, opcode_hex, name), ()
        )
        for e in top["lists"][bucket]:
            if e["opcodeHex"] == opcode_hex and e.get("name") in accepted_names:
                found = True
                current = e.get("notes", "")
                e["notes"], status = swap_managed_prefix(
                    current, expected_old, new_notes
                )
                if status == "applied":
                    applied += 1
                elif status == "skipped":
                    skipped += 1
                else:
                    print(
                        f"  WARN: {bucket} {opcode_hex} {name} notes don't match expected baseline"
                    )
                    print(f"    expected: {expected_old[:120]}")
                    print(f"    current:  {current[:120]}")
                    warned += 1
                break
        if not found:
            print(f"  WARN: no entry found for {bucket} {opcode_hex} {name}")
            warned += 1

    print(f"\nApplied {applied} note overrides ({skipped} skipped, {warned} warnings)")

    for bucket, opcode_hex, name, token in NOTE_TOKEN_APPENDS:
        for e in top["lists"][bucket]:
            if e["opcodeHex"] == opcode_hex and e.get("name") == name:
                e["notes"] = append_note_token(e.get("notes", ""), token)
                break
        else:
            print(f"  WARN: no entry found for {bucket} {opcode_hex} {name}")
            warned += 1

    retired_applied = 0
    retired_skipped = 0
    for bucket, opcode_hex, name in UNSUPPORTED_IMPLEMENTATION_OVERRIDES:
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e["name"] == name:
                if (
                    e.get("implementationAnchor") is None
                    and e.get("confidence") == "blocked"
                    and "needsReverify" not in e
                    and "reverifyMethod" not in e
                ):
                    retired_skipped += 1
                else:
                    e["implementationAnchor"] = None
                    e["confidence"] = "blocked"
                    e.pop("needsReverify", None)
                    e.pop("reverifyMethod", None)
                    retired_applied += 1
                break
        else:
            print(f"  WARN: no entry for retired anchor {bucket} {opcode_hex} {name}")
            warned += 1
    print(
        f"Applied {retired_applied} retired implementation overrides "
        f"({retired_skipped} skipped)"
    )

    reverify_applied = 0
    reverify_skipped = 0
    for bucket, opcode_hex, name in REVERIFY_OVERRIDES:
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e["name"] == name:
                if (
                    e.get("needsReverify") is True
                    and e.get("reverifyMethod") == REVERIFY_METHOD
                ):
                    reverify_skipped += 1
                else:
                    e["needsReverify"] = True
                    e["reverifyMethod"] = REVERIFY_METHOD
                    reverify_applied += 1
                break
        else:
            print(f"  WARN: no entry for reverify mark {bucket} {opcode_hex} {name}")
            warned += 1
    print(f"Applied {reverify_applied} reverify marks ({reverify_skipped} skipped)")

    name_applied = 0
    name_skipped = 0
    for bucket, opcode_hex, prior_name, new_name, new_anchor in NAME_OVERRIDES:
        found = False
        accepted_prior_names = (prior_name,) + NAME_OVERRIDE_PRIOR_ALIASES.get(
            (bucket, opcode_hex, new_name), ()
        )
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e.get("name") in (
                *accepted_prior_names,
                new_name,
            ):
                found = True
                if (
                    e.get("name") == new_name
                    and e.get("implementationAnchor") == new_anchor
                ):
                    name_skipped += 1
                else:
                    e["name"] = new_name
                    e["implementationAnchor"] = new_anchor
                    name_applied += 1
                break
        if not found:
            print(
                f"  WARN: no entry found for name override {bucket} {opcode_hex} "
                f"prior_name={prior_name}"
            )
            warned += 1
    print(f"Applied {name_applied} name overrides ({name_skipped} skipped)")

    confidence_applied = 0
    confidence_skipped = 0
    for bucket, opcode_hex, name, expected_old, confidence in CONFIDENCE_OVERRIDES:
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e.get("name") == name:
                if e.get("confidence") == confidence:
                    confidence_skipped += 1
                elif e.get("confidence") == expected_old:
                    e["confidence"] = confidence
                    confidence_applied += 1
                else:
                    print(
                        f"  WARN: {bucket} {opcode_hex} {name} confidence "
                        f"{e.get('confidence')} does not match expected baseline "
                        f"{expected_old}"
                    )
                    warned += 1
                break
        else:
            print(
                f"  WARN: no entry found for confidence override "
                f"{bucket} {opcode_hex} {name}"
            )
            warned += 1
    print(
        f"Applied {confidence_applied} confidence overrides "
        f"({confidence_skipped} skipped)"
    )

    decomp_anchor_applied = 0
    decomp_anchor_skipped = 0
    for bucket, opcode_hex, name, decomp_anchor in DECOMP_ANCHOR_OVERRIDES:
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e.get("name") == name:
                if e.get("decompAnchor") == decomp_anchor:
                    decomp_anchor_skipped += 1
                else:
                    e["decompAnchor"] = decomp_anchor
                    decomp_anchor_applied += 1
                break
        else:
            print(
                f"  WARN: no entry found for decomp-anchor override {bucket} "
                f"{opcode_hex} name={name}"
            )
            warned += 1
    print(
        f"Applied {decomp_anchor_applied} decomp-anchor overrides "
        f"({decomp_anchor_skipped} skipped)"
    )

    amb_token = f"pcap_service_ambiguous={PCAP_AMBIGUOUS_SERVICES}"
    amb_applied = 0
    amb_skipped = 0
    for bucket, opcode_hex, name in PCAP_AMBIGUOUS:
        for e in top["lists"].get(bucket, []):
            if e["opcodeHex"] == opcode_hex and e["name"] == name:
                notes = e.get("notes", "")
                if amb_token in notes:
                    amb_skipped += 1
                else:
                    e["notes"] = f"{notes}; {amb_token}" if notes else amb_token
                    amb_applied += 1
                break
        else:
            print(f"  WARN: no entry for ambiguity mark {bucket} {opcode_hex} {name}")
            warned += 1
    print(f"Applied {amb_applied} pcap-ambiguity marks ({amb_skipped} skipped)")

    world = top["lists"]["WorldClientbound"]
    before = len(world)
    top["lists"]["WorldClientbound"] = [
        e for e in world if e["opcodeHex"] not in LANE_MOVES
    ]
    print(
        f"Removed {before - len(top['lists']['WorldClientbound'])} main-lane world duplicates"
    )

    # These counts are curated input facts, not values derived from git history.
    for bucket_name, entries in top["lists"].items():
        for e in entries:
            opcode_hex = e["opcodeHex"]
            if bucket_name == "MapClientbound" and opcode_hex in LANE_MOVES:
                expected_name, count = LANE_MOVES[opcode_hex]
                if e["name"] != expected_name:
                    continue
                ruling = (
                    f"lane_ruling=moved_from_WorldClientbound; "
                    f"main_lane_count={count}; chat_lane_count=0"
                )
            elif bucket_name == "WorldClientbound" and opcode_hex in LANE_UNRESOLVED:
                ruling = (
                    "lane_ruling=unresolved_no_s2c_observation; "
                    "main_lane_count=0; chat_lane_count=0"
                )
            else:
                continue
            notes = e.get("notes", "")
            if "lane_ruling=" not in notes:
                e["notes"] = f"{notes}; {ruling}" if notes else ruling

    semantics_applied, semantics_errors = apply_client_semantics(top)
    warned += semantics_errors
    print(f"Applied {semantics_applied} client-semantics evidence links")

    battle_applied, battle_errors = apply_battle_result_semantics(top)
    warned += battle_errors
    print(f"Applied {battle_applied} battle-result semantic routes")

    achievement_applied, achievement_errors = apply_achievement_lifecycle(top)
    warned += achievement_errors
    print(f"Applied {achievement_applied} achievement lifecycle routes")

    social_applied, social_errors = apply_map_social_neighborhood(top)
    warned += social_errors
    print(f"Applied {social_applied} Map social-neighborhood routes")

    dispatch_inserted = apply_dispatch_catalog_completion(top)
    print(f"Inserted {dispatch_inserted} structural callback catalog routes")

    cluster_applied, cluster_inserted = apply_zone_dummy_cluster(top)
    print(
        f"Applied {cluster_applied} Zone dummy-callback routes "
        f"({cluster_inserted} inserted catalog rows)"
    )

    observation_applied, observation_skipped, observation_errors = (
        apply_login_prezone_attributions(top)
    )
    warned += observation_errors
    print(
        f"Applied {observation_applied} login pre-zone attributions "
        f"({observation_skipped} skipped)"
    )

    cleared_lengths = clear_unwitnessed_lengths(top)
    print(f"Cleared {cleared_lengths} unwitnessed observed-size lists")

    lobby_applied, lobby_skipped, lobby_errors = apply_lobby_census_attributions(top)
    warned += lobby_errors
    print(
        f"Applied {lobby_applied} lobby census attributions ({lobby_skipped} skipped)"
    )

    chat_inserted, chat_errors = apply_chat_header_routes(top)
    warned += chat_errors
    print(f"Inserted {chat_inserted} Chat value-2 route")

    retained_applied = apply_retained_contracts(top)
    print(f"Applied {retained_applied} retained retail contracts")

    low_pairs_applied = apply_low_pair_staging_contract(top)
    print(f"Applied {low_pairs_applied} low-opcode pair staging contracts")

    e2_applied = apply_e2_selector_contract(top)
    print(f"Applied {e2_applied} E2 selector contract")

    e3_applied = apply_e3_state_index_contract(top)
    print(f"Applied {e3_applied} E3 state index contract")

    e5_applied = apply_e5_field_staging_contract(top)
    print(f"Applied {e5_applied} E5 field staging contract")

    shadow_applied = apply_shadow_flag_contract(top)
    print(f"Applied {shadow_applied} shadow flag contract")

    stale_removed, ambiguity_added, ambiguity_removed = reconcile_pcap_notes(top)
    print(f"Removed {stale_removed} stale no-pcap note tokens")
    print(f"Added {ambiguity_added} pcap-ambiguity note tokens")
    print(f"Removed {ambiguity_removed} stale pcap-ambiguity note tokens")

    print(f"Applied {apply_layout_contracts(top)} client layout contracts")
    print(f"Applied {apply_page_citations(top)} client page citations")

    if warned:
        print(
            f"Refusing to write opcodes.json after {warned} warning(s)", file=sys.stderr
        )
        return 1

    write_json(OPCODES_PATH, catalog)
    print("Canonicalized opcodes.json")

    if not CONSTANTS_PATH.is_file():
        print(f"{CONSTANTS_PATH.name}: file missing", file=sys.stderr)
        return 1
    write_json(
        CONSTANTS_PATH,
        json.loads(CONSTANTS_PATH.read_text(encoding="utf-8")),
    )
    print("Canonicalized constants.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
