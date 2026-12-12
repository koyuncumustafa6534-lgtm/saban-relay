"""
Şaban Zero-Knowledge Relay Server (v6.0)
----------------------------------------
- Zero-knowledge: only sees HKDF-derived room_id, never master_secret or enc_key.
- Access control: enforces RELAY_API_KEY env var via X-Relay-Key header or ?key= param
  (rejects unauthorized peers immediately with WebSocket code 1008).
- Hardened limits: max devices per room, max frame size, clean disconnect handling.
"""

import asyncio
import hmac
import json
import logging
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("saban.server")

RELAY_API_KEY = os.environ.get("RELAY_API_KEY", "").strip()
MAX_DEVICES_PER_ROOM = int(os.environ.get("MAX_DEVICES_PER_ROOM", "10"))
MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MB

if not RELAY_API_KEY:
    logger.warning("RELAY_API_KEY is not set! Running in open local-dev mode.")

app = FastAPI(title="Şaban Zero-Knowledge Relay", version="6.0.0")


@dataclass
class DevicePeer:
    device_id: str
    device_name: str
    device_type: str  # "windows" | "phone" | "tablet"
    ws: WebSocket
    connected_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "device_type": self.device_type,
        }


@dataclass
class Room:
    room_id: str
    peers: Dict[str, DevicePeer] = field(default_factory=dict)

    def peer_list(self) -> List[dict]:
        return [p.to_dict() for p in self.peers.values()]


rooms: Dict[str, Room] = {}
rooms_lock = asyncio.Lock()


def is_authorized(header_key: Optional[str], query_key: Optional[str]) -> bool:
    """Validate RELAY_API_KEY in constant time when configured."""
    expected = os.environ.get("RELAY_API_KEY", "").strip()
    if not expected:
        return True
    supplied = (header_key or query_key or "").strip()
    if not supplied:
        return False
    return hmac.compare_digest(supplied, expected)


async def broadcast_room_state(room: Room) -> None:
    payload = json.dumps({"type": "room_devices", "devices": room.peer_list()})
    for peer in list(room.peers.values()):
        try:
            await peer.ws.send_text(payload)
        except Exception:
            pass


@app.get("/health")
async def health():
    return JSONResponse(
        {
            "status": "ok",
            "active_rooms": len(rooms),
            "auth_enabled": bool(os.environ.get("RELAY_API_KEY", "").strip()),
            "version": "6.0.0",
        }
    )


@app.websocket("/ws/{room_id}/{device_id}")
async def websocket_endpoint(
    websocket: WebSocket,
    room_id: str,
    device_id: str,
    name: str = Query(default="Cihaz"),
    dtype: str = Query(default="phone"),
    key: Optional[str] = Query(default=None),
):
    header_key = websocket.headers.get("x-relay-key")
    if not is_authorized(header_key, key):
        await websocket.close(code=1008, reason="Unauthorized relay key")
        return

    if len(room_id) < 8 or len(room_id) > 128:
        await websocket.close(code=1008, reason="Invalid room_id")
        return

    await websocket.accept()

    async with rooms_lock:
        room = rooms.get(room_id)
        if room is None:
            room = Room(room_id=room_id)
            rooms[room_id] = room

        if device_id not in room.peers and len(room.peers) >= MAX_DEVICES_PER_ROOM:
            await websocket.close(code=1008, reason="Room capacity exceeded")
            return

        old_peer = room.peers.get(device_id)
        if old_peer is not None:
            try:
                await old_peer.ws.close(code=4002, reason="Replaced by reconnect")
            except Exception:
                pass

        room.peers[device_id] = DevicePeer(
            device_id=device_id,
            device_name=name[:64],
            device_type=dtype if dtype in ("windows", "phone", "tablet") else "phone",
            ws=websocket,
        )
        logger.info("Device '%s' joined room %s... (%d peers)", device_id, room_id[:8], len(room.peers))
        await broadcast_room_state(room)

    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                break

            if "bytes" in message and message["bytes"] is not None:
                data: bytes = message["bytes"]
                if len(data) < 2 or len(data) > MAX_FRAME_BYTES:
                    continue
                target_len = struct.unpack("!H", data[:2])[0]
                if len(data) < 2 + target_len:
                    continue
                target_id = data[2 : 2 + target_len].decode("utf-8", errors="ignore") if target_len > 0 else ""
                body = data[2 + target_len :]

                sender_bytes = device_id.encode("utf-8")
                out_frame = struct.pack("!H", len(sender_bytes)) + sender_bytes + body

                for pid, peer in list(room.peers.items()):
                    if pid == device_id:
                        continue
                    if target_id and pid != target_id:
                        continue
                    try:
                        await peer.ws.send_bytes(out_frame)
                    except Exception:
                        pass

            elif "text" in message and message["text"] is not None:
                raw_text: str = message["text"]
                if len(raw_text) > MAX_FRAME_BYTES:
                    continue
                try:
                    envelope = json.loads(raw_text)
                except json.JSONDecodeError:
                    continue

                if envelope.get("type") == "ping":
                    await websocket.send_text('{"type":"pong"}')
                    continue

                target_id = str(envelope.get("to", ""))
                # Enforce authenticated sender identity so a device cannot spoof "from"
                envelope["from"] = device_id
                out_text = json.dumps(envelope, ensure_ascii=False)

                for pid, peer in list(room.peers.items()):
                    if pid == device_id:
                        continue
                    if target_id and pid != target_id:
                        continue
                    try:
                        await peer.ws.send_text(out_text)
                    except Exception:
                        pass

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("WebSocket error (%s): %s", device_id, exc)
    finally:
        async with rooms_lock:
            current_room = rooms.get(room_id)
            if current_room and current_room.peers.get(device_id) and current_room.peers[device_id].ws is websocket:
                del current_room.peers[device_id]
                if not current_room.peers:
                    del rooms[room_id]
                    logger.info("Room %s... closed", room_id[:8])
                else:
                    await broadcast_room_state(current_room)
