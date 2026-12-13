// Offline OpenAI-compatible mock LLM server on :8798 for local testing without an API key.
// Reads the planned checklist question from the system prompt and streams a calm spoken reply.
import http from "node:http";

const PORT = Number(process.env.MOCK_LLM_PORT || 8798);

const server = http.createServer((req, res) => {
  if (req.method !== "POST" || !req.url?.endsWith("/chat/completions")) {
    res.writeHead(404);
    res.end("not found");
    return;
  }
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let reply = "Thank you for telling me. Can you share a little more about what they asked you to do?";
    try {
      const parsed = JSON.parse(body);
      const sys = parsed.messages?.find((m) => m.role === "system")?.content || "";
      const match = sys.match(/Ask this exact next check question clearly and gently: "([^"]+)"/);
      if (match) {
        reply = `Thank you for sharing that with me. ${match[1]}`;
      } else if (sys.includes("ALREADY delivered the verdict")) {
        reply = "You are very welcome. Remember, press 1 to hear your next steps again, or press 2 for your report code.";
      }
    } catch {
      /* keep default */
    }

    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    const words = reply.split(" ");
    let i = 0;
    const tick = setInterval(() => {
      if (i >= words.length) {
        res.write("data: [DONE]\n\n");
        res.end();
        clearInterval(tick);
        return;
      }
      const chunk = (i === 0 ? "" : " ") + words[i++];
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: chunk } }] })}\n\n`);
    }, 15);
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Mock LLM listening on http://127.0.0.1:${PORT}/chat/completions`);
});
