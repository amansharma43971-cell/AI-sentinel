import { useEffect, useRef, useState } from 'react';
import { api, getToken } from '../services/api';

/**
 * Authenticated WebSocket client using short-lived single-use tickets
 * (avoids placing raw JWTs in WebSocket URL query strings).
 */
export function useWebSocket(onEvent) {
  const [connected, setConnected] = useState(false);
  const [lastError, setLastError] = useState(null);
  const [lastCloseCode, setLastCloseCode] = useState(null);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!getToken()) return;

    let ws = null;
    let closedByUser = false;
    let reconnectTimer = null;
    let disconnectGraceTimer = null;
    let attempt = 0;
    let consecutive1008 = 0;

    const clearDisconnectGrace = () => {
      if (disconnectGraceTimer) {
        clearTimeout(disconnectGraceTimer);
        disconnectGraceTimer = null;
      }
    };

    const scheduleDisconnectIndicator = () => {
      if (disconnectGraceTimer) return;
      disconnectGraceTimer = setTimeout(() => {
        disconnectGraceTimer = null;
        if (!closedByUser) setConnected(false);
      }, 1500);
    };

    const stopReconnecting = () => {
      closedByUser = true;
      clearDisconnectGrace();
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (ws) {
        ws.close();
        ws = null;
      }
      setConnected(false);
    };

    const connect = async () => {
      if (closedByUser || !getToken()) return;
      let ticket = '';
      try {
        const res = await api.getWsTicket();
        ticket = res.ticket;
      } catch (err) {
        if (closedByUser) return;
        scheduleDisconnectIndicator();
        setLastError(err.message || 'Could not obtain WebSocket ticket.');
        if (getToken()) {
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
        if (!closedByUser) setLastError(String(err));
        return;
      }

      ws.onopen = () => {
        if (closedByUser) {
          ws.close();
          return;
        }
        clearDisconnectGrace();
        attempt = 0;
        consecutive1008 = 0;
        setConnected(true);
        setLastError(null);
        setLastCloseCode(null);
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (handlerRef.current) handlerRef.current(parsed);
        } catch {
          // ignore malformed event
        }
      };

      ws.onerror = () => {
        if (!closedByUser) setLastError('WebSocket connection error.');
      };

      ws.onclose = (evt) => {
        if (closedByUser) return;
        setLastCloseCode(evt?.code ?? null);
        if (!getToken()) {
          clearDisconnectGrace();
          setConnected(false);
          setLastError('WebSocket authentication required.');
          return;
        }
        // Allow up to 3 retries on 1008 (covers server restart invalidating in-memory ticket)
        if (evt?.code === 1008) {
          consecutive1008 += 1;
          if (consecutive1008 >= 3) {
            clearDisconnectGrace();
            setConnected(false);
            setLastError('WebSocket authentication rejected.');
            return;
          }
        }
        scheduleDisconnectIndicator();
        attempt += 1;
        reconnectTimer = setTimeout(connect, Math.min(1000 * Math.pow(1.6, attempt), 15000));
      };
    };

    const onUnauth = () => {
      stopReconnecting();
      setLastError('Session expired. Please sign in again.');
    };
    window.addEventListener('sentinel:unauthorized', onUnauth);

    connect();
    const keepAlive = setInterval(() => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping');
    }, 25000);

    return () => {
      window.removeEventListener('sentinel:unauthorized', onUnauth);
      clearInterval(keepAlive);
      stopReconnecting();
    };
  }, []);

  return { connected, lastError, lastCloseCode };
}
