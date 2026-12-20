"""BloxAgent — Python-мост между нейронкой/MCP и payload'ом в Roblox."""

from .client import Client, pipe_path
from .protocol import FRAME_MAX, PROTOCOL_VERSION, BloxError, ProtocolError

__all__ = ["BloxError", "Client", "FRAME_MAX", "PROTOCOL_VERSION", "ProtocolError", "pipe_path"]
__version__ = "1.0.0"
