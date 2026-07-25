import { useState, useCallback } from 'react';

export interface ImageLoadState {
  image: HTMLImageElement | null;
  canvas: HTMLCanvasElement | null;
  ctx: CanvasRenderingContext2D | null;
  pixels: Uint8ClampedArray | null;
  error: string | null;
  loading: boolean;
}

export function useImageLoader() {
  const [state, setState] = useState<ImageLoadState>({
    image: null,
    canvas: null,
    ctx: null,
    pixels: null,
    error: null,
    loading: false,
  });

  const loadImage = useCallback((file: File): Promise<void> => {
    return new Promise((resolve, reject) => {
      setState(prev => ({ ...prev, loading: true, error: null }));

      const url = URL.createObjectURL(file);
      const img = new Image();

      img.onload = () => {
        try {
          const canvas = document.createElement('canvas');
          canvas.width = img.width;
          canvas.height = img.height;
          const ctx = canvas.getContext('2d', { willReadFrequently: true });
          if (!ctx) {
            throw new Error('Failed to get canvas context');
          }
          ctx.drawImage(img, 0, 0);
          const imageData = ctx.getImageData(0, 0, img.width, img.height);
          const pixels = imageData.data;

          setState({
            image: img,
            canvas,
            ctx,
            pixels: new Uint8ClampedArray(pixels),
            error: null,
            loading: false,
          });

          URL.revokeObjectURL(url);
          resolve();
        } catch (err) {
          URL.revokeObjectURL(url);
          setState(prev => ({
            ...prev,
            loading: false,
            error: err instanceof Error ? err.message : 'Failed to process image',
          }));
          reject(err);
        }
      };

      img.onerror = () => {
        URL.revokeObjectURL(url);
        setState(prev => ({
          ...prev,
          loading: false,
          error: 'Failed to load image',
        }));
        reject(new Error('Failed to load image'));
      };

      img.src = url;
    });
  }, []);

  const reset = useCallback(() => {
    setState({
      image: null,
      canvas: null,
      ctx: null,
      pixels: null,
      error: null,
      loading: false,
    });
  }, []);

  return { ...state, loadImage, reset };
}
