/**
 * The agent's own log, where no service manager keeps it (the scheduled task on
 * Windows, launchd on macOS): one file and one older one, so it can run for
 * years without filling the disk.
 */
import fs from "node:fs";
import path from "node:path";

export const LOG_LIMIT = 5 * 1024 * 1024;

/** Appends to a file, moving it to "<file>.1" when it reaches the limit. Never throws. */
export function rotatingWriter(file: string, limit = LOG_LIMIT) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  let size = fs.statSync(file, { throwIfNoEntry: false })?.size ?? 0;
  return (chunk: string | Uint8Array) => {
    const data = Buffer.from(typeof chunk === "string" ? chunk.replace(/\x1b\[[0-9;]*m/g, "") : chunk);
    if (size && size + data.length > limit) {
      try {
        fs.rmSync(`${file}.1`, { force: true });
        fs.renameSync(file, `${file}.1`);
      } catch {
        // Someone has it open: start this file over instead of growing without end.
        try {
          fs.truncateSync(file);
        } catch {
          return;
        }
      }
      size = 0;
    }
    try {
      fs.appendFileSync(file, data);
      size += data.length;
    } catch {
      // A full disk must not stop the agent.
    }
  };
}

/** Send everything this process prints to the file. */
export function logToFile(file: string) {
  const write = rotatingWriter(file);
  for (const stream of [process.stdout, process.stderr]) {
    stream.write = ((chunk: string | Uint8Array, encoding?: unknown, done?: unknown) => {
      write(chunk);
      const cb = typeof encoding === "function" ? encoding : done;
      if (typeof cb === "function") process.nextTick(cb as () => void);
      return true;
    }) as typeof stream.write;
  }
  // Crashes too: the service manager starts it again.
  process.on("uncaughtExceptionMonitor", (err) => write(`${new Date().toISOString()} ${err.stack ?? String(err)}\n`));
}
