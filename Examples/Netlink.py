
import asyncio
import struct
import uuid
import zlib
import websockets


def _write_7bit_int(value: int) -> bytes:
	if value < 0:
		raise ValueError("Negative length")
	out = bytearray()
	while True:
		b = value & 0x7F
		value >>= 7
		if value:
			b |= 0x80
		out.append(b)
		if not value:
			return bytes(out)


def _read_7bit_int(data: bytes, offset: int):
	value = 0
	shift = 0
	while True:
		if offset >= len(data):
			raise ValueError("Unexpected end of message")
		b = data[offset]
		offset += 1
		value |= (b & 0x7F) << shift
		if (b & 0x80) == 0:
			return value, offset
		shift += 7
		if shift > 35:
			raise ValueError("Invalid 7-bit integer")


def _write_string(value: str) -> bytes:
	encoded = (value or "").encode("utf-8")
	return _write_7bit_int(len(encoded)) + encoded


def _read_string(data: bytes, offset: int):
	length, offset = _read_7bit_int(data, offset)
	end = offset + length
	if end > len(data):
		raise ValueError("Unexpected end of message")
	return data[offset:end].decode("utf-8"), end


def _to_bytes(data) -> bytes:
	if data is None:
		return b""
	if isinstance(data, bytes):
		return data
	if isinstance(data, bytearray):
		return bytes(data)
	if isinstance(data, str):
		return data.encode("utf-8")
	return bytes(data)


def encode_message(headers: dict, data, query_id: bytes, is_query_response: bool, is_valid: bool = True) -> bytes:
	out = bytearray()
	out += _write_7bit_int(len(headers))
	for key, value in headers.items():
		out += _write_string(str(key))
		out += _write_string(str(value))

	payload = _to_bytes(data)
	out += _write_7bit_int(len(payload))
	out += payload
	if len(query_id) != 16:
		raise ValueError("QueryId must be 16 bytes")
	out += query_id
	out.append(1 if is_query_response else 0)
	out.append(1 if is_valid else 0)
	return bytes(out)


def decode_message(data: bytes, offset: int = 0):
	header_count, offset = _read_7bit_int(data, offset)
	headers = {}
	for _ in range(header_count):
		key, offset = _read_string(data, offset)
		value, offset = _read_string(data, offset)
		headers[key] = value

	data_length, offset = _read_7bit_int(data, offset)
	end = offset + data_length
	if end > len(data):
		raise ValueError("Unexpected end of message")
	payload = data[offset:end]
	offset = end
	if offset + 16 > len(data):
		raise ValueError("Unexpected end of message")
	query_id = data[offset:offset + 16]
	offset += 16
	if offset + 2 > len(data):
		raise ValueError("Unexpected end of message")
	is_query_response = data[offset] != 0
	is_valid = data[offset + 1] != 0
	offset += 2
	return {
		"headers": headers,
		"data": payload,
		"query_id": query_id,
		"is_query_response": is_query_response,
		"is_valid": is_valid,
	}, offset


class NetlinkClient:

	"""
	Client for the NetLink V2 protocol (unencrypted only) on the WebSocket transport.
	"""

	def __init__(self, uri, verbose=False):
		self.uri = uri
		self.receivedPacketsCounter = 0
		self.id = ''
		self.verbose = verbose
		self.websocket = None
		self.link_id_bytes = None
		self.handshake_complete = False
		self.send_sequence = 0
		self.receive_sequence = 0
		self.pending_queries = {}
		self.send_lock = None

	def isConnected(self):
		return self.websocket != None and self.handshake_complete

	# Override this with your own handler
	async def handleCommand(self, command='', headers=None, data=b''):
		pass # default implementation does nothing

	# Override this with your own handler
	async def handleQuery(self, query='', headers=None, data=b''):
		pass # default implementation does nothing

	async def _wait_for_handshake(self):
		while self.websocket is not None and not self.handshake_complete:
			await asyncio.sleep(0.01)
		if self.websocket is None or not self.handshake_complete:
			raise ConnectionError("Not connected")

	async def _send_v2(self, headers: dict, data, query_id: bytes, is_query_response: bool, is_valid: bool = True):
		async with self.send_lock:
			if self.websocket is None or not self.handshake_complete:
				raise ConnectionError("Not connected")
			base = encode_message(headers, data, query_id, is_query_response, is_valid)
			packet = b'\x10' + struct.pack('>Q', self.send_sequence) + base
			self.send_sequence += 1
			await self.websocket.send(packet)

	async def sendCommand(self, command='', headers=None, data=b''):
		await self._wait_for_handshake()
		command_headers = dict(headers or {})
		command_headers['command'] = command
		await self._send_v2(command_headers, data, bytes(16), False, True)

	async def sendQuery(self, query='', headers=None, data=b''):
		await self._wait_for_handshake()
		query_headers = dict(headers or {})
		query_headers['query'] = query
		query_id = uuid.uuid4().bytes_le
		future = asyncio.get_running_loop().create_future()
		self.pending_queries[query_id] = future
		try:
			await self._send_v2(query_headers, data, query_id, False, True)
			return await future
		finally:
			self.pending_queries.pop(query_id, None)

	async def runAsync(self):
		# Continually connect with the V2 binary subprotocol.
		async for websocket in websockets.connect(self.uri, subprotocols=["netlink-v2"]):
			try:
				print('connected')
				self.websocket = websocket
				self.link_id_bytes = None
				self.id = ''
				self.receivedPacketsCounter = 0
				self.handshake_complete = False
				self.send_sequence = 0
				self.receive_sequence = 0
				self.pending_queries = {}
				self.send_lock = asyncio.Lock()
				async for message in websocket:
					await self.__process(message)
			except websockets.ConnectionClosed:
				print('disconnected')
				continue
			finally:
				for future in self.pending_queries.values():
					if not future.done():
						future.set_exception(ConnectionError("Connection closed"))
				self.pending_queries = {}
				self.handshake_complete = False
				self.websocket = None

	def runSync(self):
		asyncio.run(self.runAsync())

	async def __process(self, message):
		if self.verbose:
			print(message)
		if isinstance(message, str):
			raise ValueError("Expected binary WebSocket message")
		data = bytes(message)
		self.receivedPacketsCounter += 1

		if self.link_id_bytes is None:
			if len(data) != 16:
				raise ValueError("Invalid link ID")
			self.link_id_bytes = data
			self.id = str(uuid.UUID(bytes_le=data))
			return

		if not self.handshake_complete:
			if len(data) < 1 or data[0] != 0:
				raise ValueError("Invalid unencrypted V2 handshake frame")
			msg, _ = decode_message(data, 1)
			headers = msg["headers"]
			if msg["is_query_response"]:
				raise ValueError("Unexpected handshake response")
			if headers.get("query") != "StartEncrypt":
				raise ValueError("Expected StartEncrypt handshake")
			if headers.get("protocolVersion") != "2" or headers.get("v2Encryption") != "0":
				raise ValueError("Server does not support unencrypted V2")

			response_headers = {
				"query": "StartEncrypt",
				"protocolVersion": "2",
				"v2Encryption": "0",
			}
			response = b'\x00' + encode_message(response_headers, b'', msg["query_id"], True, True)
			async with self.send_lock:
				await self.websocket.send(response)
			self.handshake_complete = True
			self.send_sequence = 0
			self.receive_sequence = 0
			return

		if len(data) < 9:
			raise ValueError("V2 message too short")
		flags = data[0]
		if (flags & 0x10) == 0:
			raise ValueError("Expected V2 frame")
		if (flags & 0x20) != 0:
			raise ValueError("Encrypted V2 is not supported by this client")
		if (flags & ~0x11) != 0:
			raise ValueError("Invalid V2 frame flags")
		sequence = struct.unpack_from('>Q', data, 1)[0]
		if sequence != self.receive_sequence:
			raise ValueError("Unexpected V2 sequence")
		self.receive_sequence += 1
		payload = data[9:]
		if (flags & 0x01) != 0:
			payload = zlib.decompress(payload, -15)

		msg, _ = decode_message(payload, 0)
		await self.__dispatch(msg)

	async def __dispatch(self, msg):
		headers = msg["headers"]
		if "response" in headers:
			future = self.pending_queries.pop(msg["query_id"], None)
			if future is not None and not future.done():
				future.set_result(headers.get("response", ""))
			return

		if "command" in headers:
			await self.handleCommand(headers["command"], headers, msg["data"])
			return

		if "query" in headers:
			response = await self.handleQuery(headers["query"], headers, msg["data"])
			await self._send_v2(
				{"response": "" if response is None else response},
				b'',
				msg["query_id"],
				True,
				True)


"""
Example usage
"""

if __name__ == '__main__' :

	async def myCommandHandler(command = '', headers = None, data = b''):
		print('Custom Handling of command recveived from server:', command)

	async def myQueryHandler(query = '', headers = None, data = b''):
		print('Custom Handling of query requested from server:', query)
		return 'Ok boss!'

	client = NetlinkClient('ws://localhost:5555', verbose = False)
	client.handleCommand = myCommandHandler
	client.handleQuery = myQueryHandler

	# only client <- server
	#client.runSync()

	# client <-> server
	async def listen_task() : await client.runAsync() # client <- server
	async def send_task(): # client -> server
		while True:
			if client.isConnected() :
				await asyncio.sleep(4)
				await client.sendCommand('myCommand')
				await asyncio.sleep(1)
				response = await client.sendQuery('myQuery')
				print('Response from server', response)
			else :
				print('waiting for connection')
				await asyncio.sleep(1)


	async def tasks() : await asyncio.gather(listen_task(), send_task())
	asyncio.run(tasks())
