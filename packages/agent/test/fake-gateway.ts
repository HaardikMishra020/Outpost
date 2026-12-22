import { GatewayClient } from "../src/gateway.js";

export type FakeAnswer =
  | { json: unknown; text?: string; usage?: { input_tokens: number; output_tokens: number } }
  | { text: string }
  | { status: number; error: { code: string; message: string } };

/** A GatewayClient whose fetch returns scripted answers and records each request body. */
export function fakeGateway(answers: FakeAnswer[]) {
  const requests: any[] = [];
  const waits: number[] = [];
  let i = 0;
  const fetchImpl = (async (_url: string, init?: RequestInit) => {
    if (init?.body) requests.push(JSON.parse(String(init.body)));
    const a = answers[i++];
    if (!a) throw new Error("fake gateway: no more scripted answers");
    if ("status" in a) {
      return new Response(JSON.stringify({ ok: false, error: a.error }), { status: a.status });
    }
    const json = "json" in a ? a.json : null;
    const text = "text" in a && a.text !== undefined ? a.text : JSON.stringify(json);
    return new Response(
      JSON.stringify({ id: `r${i}`, model: "small", output_text: text, output_json: json, ...("usage" in a && a.usage ? { usage: a.usage } : {}) }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }) as typeof fetch;

  const client = new GatewayClient({
    baseUrl: "https://gateway.test",
    apiKey: "air_test",
    fetchImpl,
    sleep: async (ms) => {
      waits.push(ms);
    },
  });
  return { client, requests, waits };
}

export const call = (tool: string, args: unknown, why = "because") => ({
  json: { action: "call_tool", tool, arguments: JSON.stringify(args), message: why },
});
export const finish = (message: string) => ({
  json: { action: "finish", tool: "", arguments: "{}", message },
});
