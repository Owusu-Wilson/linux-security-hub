export type UsagePeriod = 'day' | 'week' | 'month';

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

export function maxBytes(items: { bytesSent: number; bytesReceived: number }[]): number {
  return Math.max(...items.flatMap(i => [i.bytesSent, i.bytesReceived]), 1);
}
