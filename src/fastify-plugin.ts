import { LogLevel } from "@ugursahinkaya/shared-types";
import { SecureAuth } from "@ugursahinkaya/secure-auth";
import { FastifyInstance } from "fastify";
import { SecureSocketServer } from "./index.js";

export function SecureSocketServerPlugin(
  fastify: FastifyInstance,
  options: {
    logLevel?: LogLevel;
    authProvider?: string;
  },
  done: Function
) {
  const _fastify = fastify as { secureAuth?: SecureAuth<any> };
  let whoIs;
  if (!options.authProvider && _fastify.secureAuth) {
    whoIs = _fastify.secureAuth.whoIs;
  }
  const secureSocketServer = new SecureSocketServer({
    logLevel: options.logLevel,
    whoIs,
    authProvider: options.authProvider,
  });
  fastify.server.on("upgrade", async (request, socket, head) => {
    if (!request.url) {
      socket.destroy();
      return;
    }
    const regex = /^\/ws\/.+$/;

    if (regex.test(request.url) && secureSocketServer.init()) {
      secureSocketServer.wss?.handleUpgrade(request, socket, head, (ws) => {
        secureSocketServer.wss?.emit("connection", ws, request);
      });
    } else {
      socket.destroy();
    }
  });
  done();
}
