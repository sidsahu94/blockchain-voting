// backend/src/server.js
import http from 'http';
import jwt from 'jsonwebtoken';
import { Server } from 'socket.io';
import app from './app.js';
import { env } from './config/env.js';
import { initDatabase, pool } from './config/database.js';
import { corsOriginValidator } from './config/security.js';

const server = http.createServer(app);

const io = new Server(server, {
  cors: {
    origin: corsOriginValidator,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']
  }
});

const parseCookieValue = (cookieHeader, name) => {
  if (!cookieHeader) return null;
  const match = cookieHeader.split(';').map((p) => p.trim()).find((p) => p.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.substring(name.length + 1)) : null;
};

io.use((socket, next) => {
  const cookieToken = parseCookieValue(socket.handshake.headers?.cookie, 'sc_session');
  const authHeader = socket.handshake.headers?.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const token = cookieToken || bearerToken || socket.handshake.auth?.token;

  if (!token) {
    return next(new Error('Authentication required for telemetry socket.'));
  }

  try {
    const decoded = jwt.verify(token, env.JWT_SECRET);
    socket.user = { id: decoded.id, role: decoded.role };
    return next();
  } catch {
    return next(new Error('Invalid or expired telemetry session token.'));
  }
});

io.on('connection', (socket) => {
  console.log(`Client connected to telemetry: ${socket.id} (${socket.user?.id || 'unknown'})`);

  io.emit('NETWORK_METRICS', {
    connectedClients: io.engine.clientsCount
  });

  socket.on('disconnect', () => {
    io.emit('NETWORK_METRICS', {
      connectedClients: io.engine.clientsCount
    });
  });
});

(async () => {
  try {
    const dbConnected = await initDatabase();
    
    // In standalone / monolithic development mode, automatically start the consensus engine and miner
    // (In multi-instance PM2/Docker production, these run as isolated singletons)
    if (
      dbConnected &&
      process.env.NODE_APP_INSTANCE === undefined &&
      process.env.pm_id === undefined &&
      process.env.STANDALONE !== 'false'
    ) {
      try {
        const { PBFTService } = await import('./services/pbft.service.js');
        const { startMiner } = await import('./workers/miner.worker.js');
        PBFTService.start();
        startMiner();
        console.log('In-process PBFT Consensus & Miner initialized for standalone mode');
      } catch (e) {
        console.warn('PBFT Consensus in-process hook note:', e.message);
      }
    } else if (!dbConnected) {
      console.warn('Database offline: skipping in-process PBFT miner startup until PostgreSQL is reachable.');
    }

    server.listen(env.PORT, () => {
      console.log(`
======================================================
SECURECHAIN API GATEWAY ACTIVE
REST API Port: ${env.PORT}
WebSocket Telemetry Online
======================================================
      `);
    });

    const shutdown = (signal) => {
      console.log(`Received ${signal}. Closing HTTP server and DB pool gracefully...`);
      io.close();
      server.close(async () => {
        try {
          await pool.end();
        } catch (poolErr) {
          console.error('Error closing DB pool:', poolErr.message);
        }
        process.exit(0);
      });
      setTimeout(() => process.exit(1), 10000).unref();
    };

    process.once('SIGTERM', () => shutdown('SIGTERM'));
    process.once('SIGINT', () => shutdown('SIGINT'));

  } catch (error) {
    console.error('Fatal startup error:', error.message);
    process.exit(1);
  }
})();