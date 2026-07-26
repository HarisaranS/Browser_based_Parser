export interface BitPlaneData {
  channel: 'R' | 'G' | 'B' | 'combined';
  bitIndex: number;
  dataUrl: string;
}

export function extractBitPlane(
  pixels: Uint8ClampedArray,
  width: number,
  height: number,
  channel: 'R' | 'G' | 'B' | 'combined',
  bitIndex: number
): BitPlaneData {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d')!;
  const imageData = ctx.createImageData(width, height);
  const data = imageData.data;

  const channelOffsets: Record<string, number> = { R: 0, G: 1, B: 2 };

  for (let i = 0; i < pixels.length; i += 4) {
    const pixelIndex = i / 4;
    const x = pixelIndex % width;
    const y = Math.floor(pixelIndex / width);
    const targetIndex = (y * width + x) * 4;

    let bitValue = 0;
    if (channel === 'combined') {
      const r = pixels[i] & (1 << bitIndex);
      const g = pixels[i + 1] & (1 << bitIndex);
      const b = pixels[i + 2] & (1 << bitIndex);
      bitValue = (r | g | b) ? 255 : 0;
    } else {
      const offset = channelOffsets[channel];
      bitValue = pixels[i + offset] & (1 << bitIndex) ? 255 : 0;
    }

    data[targetIndex] = bitValue;
    data[targetIndex + 1] = bitValue;
    data[targetIndex + 2] = bitValue;
    data[targetIndex + 3] = 255;
  }

  ctx.putImageData(imageData, 0, 0);
  return {
    channel,
    bitIndex,
    dataUrl: canvas.toDataURL('image/png'),
  };
}

export function extractAllBitPlanes(
  pixels: Uint8ClampedArray,
  width: number,
  height: number
): BitPlaneData[] {
  const planes: BitPlaneData[] = [];
  const channels: Array<'R' | 'G' | 'B' | 'combined'> = ['R', 'G', 'B', 'combined'];

  for (const ch of channels) {
    for (let bit = 0; bit < 8; bit++) {
      planes.push(extractBitPlane(pixels, width, height, ch, bit));
    }
  }

  return planes;
}
