// frontend/src/utils/socket.js
import { io } from 'socket.io-client';

const SOCKET_URL = import.meta.env.PROD
  ? window.location.origin
  : 'http://localhost:4000';

const socket = io(SOCKET_URL, {
  autoConnect: false,
  withCredentials: true,
  reconnection: true,
  reconnectionAttempts: 10,
  reconnectionDelay: 1000,
  reconnectionDelayMax: 5000,
  timeout: 20000,
  transports: ['websocket', 'polling']
});

socket.on('connect', () => {
  console.log('Secure Telemetry WebSocket Connected');
});

socket.on('disconnect', (reason) => {
  console.warn(`WebSocket Disconnected: ${reason}`);
});

socket.on('connect_error', (error) => {
  console.error('WebSocket Connection Error:', error.message);
});

export default socket;
