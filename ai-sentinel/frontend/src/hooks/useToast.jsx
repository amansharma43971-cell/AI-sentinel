import React, { useCallback } from 'react';
import { Toaster, toast } from 'sonner';
import { useTheme } from '../contexts/ThemeContext';

export function ToastProvider({ children }) {
  const { theme } = useTheme();
  return (
    <>
      {children}
      <Toaster
        position="bottom-right"
        theme={theme}
        richColors
        closeButton
        toastOptions={{
          classNames: {
            toast:
              '!rounded-xl !border !border-line-strong !bg-surface/95 !backdrop-blur-md !shadow-glass !font-sans',
            title: '!text-sm !font-medium !text-ink-primary',
            description: '!text-xs !text-ink-secondary',
          },
        }}
      />
    </>
  );
}

export function useToast() {
  const showToast = useCallback((message, type = 'info', duration = 4200) => {
    const opts = { duration };
    if (type === 'success') toast.success(message, opts);
    else if (type === 'error') toast.error(message, opts);
    else if (type === 'warning') toast.warning(message, opts);
    else toast.info(message, opts);
  }, []);

  return { showToast };
}
