"""Deterministic loopback model transport tests; never starts or downloads a model."""
import io
import json
import unittest
from unittest.mock import patch
from ai import local_http
from ai.local_http import chat


class SocketDouble:
    def __init__(self,data):self.data=io.BytesIO(data);self.sent=b"";self.timeouts=[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def settimeout(self,value):self.timeouts.append(value)
    def sendall(self,data):self.sent=data
    def recv(self,size):return self.data.read(size)


class ModelTransportTests(unittest.TestCase):
    def setUp(self):
        local_http.reset_state()
        self.addCleanup(local_http.reset_state)

    def test_fixed_loopback_no_proxy_and_bounded_json(self):
        payload=json.dumps({"message":{"content":"{}"}}).encode()
        sock=SocketDouble(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(payload)).encode()+b"\r\n\r\n"+payload)
        with patch("ai.local_http.socket.create_connection",return_value=sock) as connect:
            self.assertEqual(chat({"model":"test"})["message"]["content"],"{}")
        self.assertEqual(connect.call_args.args[0],("127.0.0.1",11434))
        self.assertIn(b"Connection: close",sock.sent)
        # H-1 (11 Dec 2026): the first request may include the model load and the first prompt
        # evaluation, so it gets the cold deadline; the next one with the same prompt the warm one.
        self.assertTrue(all(0<value<=local_http.COLD_DEADLINE for value in sock.timeouts))
        self.assertGreater(max(sock.timeouts),local_http.WARM_DEADLINE)
        again=SocketDouble(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(payload)).encode()+b"\r\n\r\n"+payload)
        with patch("ai.local_http.socket.create_connection",return_value=again):
            chat({"model":"test"})
        self.assertTrue(all(0<value<=local_http.WARM_DEADLINE for value in again.timeouts))
        sent=json.loads(sock.sent.split(b"\r\n\r\n",1)[1])
        self.assertEqual(sent["keep_alive"],"30m")
        self.assertEqual(sent["options"]["num_ctx"],4096)

    def test_redirect_and_oversized_payload_are_rejected(self):
        for raw in (b"HTTP/1.1 302 Found\r\nLocation: https://external.invalid\r\n\r\n", b"x"*81921):
            with patch("ai.local_http.socket.create_connection",return_value=SocketDouble(raw)):
                with self.assertRaises(ValueError):chat({})

    def test_absolute_deadline_prevents_drip_feed_extension(self):
        sock=SocketDouble(b"HTTP/1.1 200 OK\r\n\r\n{}")
        clock=iter([0,0,0]+[31]*8)                     # the deadline is fixed before the first byte arrives
        with patch("ai.local_http.socket.create_connection",return_value=sock),patch("ai.local_http.time.monotonic",side_effect=lambda:next(clock)):
            with self.assertRaises(TimeoutError) as caught:chat({},timeout=30)
        self.assertIn("still loading",str(caught.exception))       # one plain sentence, not "timed out"
        self.assertNotIn("timed out",str(caught.exception))
