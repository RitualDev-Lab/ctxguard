/**
 * Strips trailing forward slashes (`/`) from a URL or path in linear time.
 */
export function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

/**
 * Strips leading and trailing hyphens (`-`) from a string in linear time.
 */
export function stripEdgeDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 45) {
    start += 1;
  }
  while (end > start && value.charCodeAt(end - 1) === 45) {
    end -= 1;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}
