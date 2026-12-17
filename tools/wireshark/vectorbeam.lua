-- VectorBeam Protocol v1 Wireshark Dissector
-- Install: copy to your Wireshark Personal Lua Plugins folder and reload Lua plugins (Ctrl+Shift+L).
--   macOS: ~/.local/lib/wireshark/plugins/vectorbeam.lua
--   Linux: ~/.local/lib/wireshark/plugins/vectorbeam.lua
--   Windows: %APPDATA%\Wireshark\plugins\vectorbeam.lua

local vb_ctrl = Proto("vectorbeam_ctrl", "VectorBeam Control (TCP)")
local f_ctrl_magic   = ProtoField.string("vectorbeam_ctrl.magic", "Magic")
local f_ctrl_version = ProtoField.uint8("vectorbeam_ctrl.version", "Version", base.DEC)
local f_ctrl_kind    = ProtoField.uint8("vectorbeam_ctrl.kind", "Message Kind", base.DEC)
local f_ctrl_len     = ProtoField.uint32("vectorbeam_ctrl.length", "Payload Length", base.DEC)
local f_ctrl_payload = ProtoField.bytes("vectorbeam_ctrl.payload", "Postcard Payload")

vb_ctrl.fields = { f_ctrl_magic, f_ctrl_version, f_ctrl_kind, f_ctrl_len, f_ctrl_payload }

local ctrl_kinds = {
    [0]  = "Hello",
    [1]  = "PairRequest",
    [2]  = "PairChallenge",
    [3]  = "PairVerify",
    [4]  = "PairAck",
    [5]  = "DisplayConfigRequest",
    [6]  = "DisplayConfigAck",
    [7]  = "InputEvent",
    [8]  = "BitrateFeedback",
    [9]  = "KeyframeRequest",
    [10] = "AudioControl",
    [11] = "ClockSyncPing",
    [12] = "ClockSyncPong",
    [13] = "Ping",
    [14] = "Pong",
    [15] = "Goodbye",
}

function vb_ctrl.dissector(buffer, pinfo, tree)
    if buffer:len() < 8 then return end
    if buffer(0, 2):string() ~= "VB" then return end

    pinfo.cols.protocol = "VectorBeam-Ctrl"
    local version = buffer(2, 1):uint()
    local kind    = buffer(3, 1):uint()
    local plen    = buffer(4, 4):uint()
    local kname   = ctrl_kinds[kind] or "Unknown"

    pinfo.cols.info = string.format("%s (v%d, %d bytes)", kname, version, plen)
    local subtree = tree:add(vb_ctrl, buffer(), "VectorBeam Control Frame")
    subtree:add(f_ctrl_magic, buffer(0, 2))
    subtree:add(f_ctrl_version, buffer(2, 1))
    subtree:add(f_ctrl_kind, buffer(3, 1)):append_text(" (" .. kname .. ")")
    subtree:add(f_ctrl_len, buffer(4, 4))
    if buffer:len() > 8 then
        subtree:add(f_ctrl_payload, buffer(8))
    end
end

local vb_media = Proto("vectorbeam_media", "VectorBeam Media (UDP)")
local f_media_magic     = ProtoField.string("vectorbeam_media.magic", "Magic")
local f_media_flags     = ProtoField.uint8("vectorbeam_media.flags", "Flags", base.HEX)
local f_media_stream    = ProtoField.uint8("vectorbeam_media.stream_id", "Stream ID", base.DEC)
local f_media_frame_id  = ProtoField.uint32("vectorbeam_media.frame_id", "Frame ID", base.DEC)
local f_media_ts        = ProtoField.uint64("vectorbeam_media.timestamp_us", "Timestamp (us)", base.DEC)
local f_media_shard_idx = ProtoField.uint16("vectorbeam_media.shard_index", "Shard Index", base.DEC)
local f_media_data_cnt  = ProtoField.uint16("vectorbeam_media.data_shards", "Data Shards", base.DEC)
local f_media_par_cnt   = ProtoField.uint16("vectorbeam_media.parity_shards", "Parity Shards", base.DEC)
local f_media_plen      = ProtoField.uint16("vectorbeam_media.payload_len", "Payload Length", base.DEC)
local f_media_payload   = ProtoField.bytes("vectorbeam_media.payload", "Shard Payload")

vb_media.fields = {
    f_media_magic, f_media_flags, f_media_stream, f_media_frame_id, f_media_ts,
    f_media_shard_idx, f_media_data_cnt, f_media_par_cnt, f_media_plen, f_media_payload
}

local function flags_summary(flags)
    local parts = {}
    if bit.band(flags, 0x01) ~= 0 then table.insert(parts, "KEYFRAME") end
    if bit.band(flags, 0x02) ~= 0 then table.insert(parts, "EOF") end
    if bit.band(flags, 0x04) ~= 0 then table.insert(parts, "FEC_PARITY") end
    if bit.band(flags, 0x08) ~= 0 then table.insert(parts, "ENCRYPTED") end
    if #parts == 0 then return "NONE" end
    return table.concat(parts, "|")
end

function vb_media.dissector(buffer, pinfo, tree)
    if buffer:len() < 24 then return end
    if buffer(0, 2):string() ~= "VM" then return end

    pinfo.cols.protocol = "VectorBeam-Media"
    local flags     = buffer(2, 1):uint()
    local stream_id = buffer(3, 1):uint()
    local frame_id  = buffer(4, 4):uint()
    local shard_idx = buffer(16, 2):uint()
    local data_cnt  = buffer(18, 2):uint()
    local par_cnt   = buffer(20, 2):uint()
    local plen      = buffer(22, 2):uint()
    local sname     = (stream_id == 0 and "Video") or (stream_id == 1 and "Audio") or "Other"

    pinfo.cols.info = string.format(
        "%s Frame=%d Shard=%d/%d+%d [%s] (%d B)",
        sname, frame_id, shard_idx, data_cnt, par_cnt, flags_summary(flags), plen
    )

    local subtree = tree:add(vb_media, buffer(), "VectorBeam Media Packet")
    subtree:add(f_media_magic, buffer(0, 2))
    subtree:add(f_media_flags, buffer(2, 1)):append_text(" (" .. flags_summary(flags) .. ")")
    subtree:add(f_media_stream, buffer(3, 1)):append_text(" (" .. sname .. ")")
    subtree:add(f_media_frame_id, buffer(4, 4))
    subtree:add(f_media_ts, buffer(8, 8))
    subtree:add(f_media_shard_idx, buffer(16, 2))
    subtree:add(f_media_data_cnt, buffer(18, 2))
    subtree:add(f_media_par_cnt, buffer(20, 2))
    subtree:add(f_media_plen, buffer(22, 2))
    if buffer:len() > 24 then
        subtree:add(f_media_payload, buffer(24))
    end
end

local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(4242, vb_ctrl)

local udp_table = DissectorTable.get("udp.port")
udp_table:add(4243, vb_media)
