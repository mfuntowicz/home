// A short answer fits with its question; a long one starts at its first line.
export function readingOffset(answerTop, contentHeight, viewportHeight) {
  return Math.max(0, Math.min(answerTop, contentHeight - viewportHeight))
}
