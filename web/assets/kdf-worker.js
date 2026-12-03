'use strict';
// Runs Argon2id off the main thread so the page stays responsive. Receives the
// password as bytes, returns 32 raw bytes, and wipes its copy of the password.
importScripts('/assets/argon2.js');

self.onmessage = async (event) => {
  const { password, salt, params } = event.data || {};
  const pw = new Uint8Array(password);
  try {
    const result = await self.hashwasm.argon2id({
      password: pw,
      salt: new Uint8Array(salt),
      iterations: params.time_cost,
      memorySize: params.memory_cost,
      parallelism: params.parallelism,
      hashLength: 32,
      outputType: 'binary',
    });
    pw.fill(0);
    self.postMessage({ result: result.buffer }, [result.buffer]);
  } catch (error) {
    pw.fill(0);
    self.postMessage({ error: 'Key derivation failed' });
  }
};
