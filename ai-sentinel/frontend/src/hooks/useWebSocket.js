import { useEffect, useRef, useState } from 'react';
import { api, getToken } from '../services/api';

/**
 * Authenticated WebSocket client using short-lived single-use tickets
 * (avoids placing raw JWTs in WebSocket URL query strings).
 */
export function useWebSocket(onEvent) {
  const [connected, setConnected] = useState(false);
  const [lastError, setLastError] = useState(null);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!getToken()) return;

    let ws = null;
    let closedByUser = false;
    let reconnectTimer = null;
    let attempt = 0;

    const connect = async () => {
      if (closedByUser || !getToken()) return;
      let ticket = '';
      try {
        const res = await api.getWsTicket();
        ticket = res.ticket;
      } catch (err) {
        setConnected(false);
        setLastError(err.message || 'Could not obtain WebSocket ticket.');
        if (!closedByUser) {
          attempt += 1;
          reconnectTimer = setTimeout(connect, Math.min(1000 * Math.pow(1.6, attempt), 15000));
        }
        return;
      }

      if (closedByUser) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/api/ws/events?ticket=${encodeURIComponent(ticket)}`;
      try {
        ws = new WebSocket(url);
      } catch (err) {
        setLastError(String(err));
        return;
      }

      ws.onopen = () => {
        attempt = 0;
        setConnected(true);
        setLastError(null);
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (handlerRef.current) handlerRef.current(parsed);
        } catch {
          // ignore malformed event
        }
      };

      ws.onerror = () => setLastError('WebSocket connection error.');

      ws.onclose = () => {
        setConnected(false);
        if (!closedByUser) {
          attempt += 1;
          reconnectTimer = setTimeout(connect, Math.min(1000 * Math.pow(1.6, attempt), 15000));
        }
      };
    };

    connect();
    const keepAlive = setInterval(() => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping');
    }, 25000);

    return () => {
      closedByUser = true;
      clearInterval(keepAlive);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, []);

  return { connected, lastError };
}
