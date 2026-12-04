class RequestSizeLimitMiddleware:
    """Reject HTTP request bodies larger than the configured limit."""

    def __init__(self, app, max_body_size: int = 1_000_000) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length = next(
            (
                value
                for name, value in scope.get("headers", [])
                if name.lower() == b"content-length"
            ),
            None,
        )

        if content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                await self._reject(send, 400, "Invalid Content-Length.")
                return

            if declared_size < 0:
                await self._reject(send, 400, "Invalid Content-Length.")
                return

            if declared_size > self.max_body_size:
                await self._reject(send, 413, "Request body too large.")
                return

        body_messages = []
        total_size = 0

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            body = message.get("body", b"")
            total_size += len(body)

            if total_size > self.max_body_size:
                await self._reject(send, 413, "Request body too large.")
                return

            body_messages.append(message)

            if not message.get("more_body", False):
                break

        message_index = 0

        async def replay_receive():
            nonlocal message_index

            if message_index < len(body_messages):
                message = body_messages[message_index]
                message_index += 1
                return message

            return await receive()

        await self.app(scope, replay_receive, send)

    async def _reject(
        self,
        send,
        status_code: int,
        detail: str,
    ) -> None:
        import json

        body = json.dumps({"detail": detail}).encode()

        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )

        await send(
            {
                "type": "http.response.body",
                "body": body,
            }
        )
