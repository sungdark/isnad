// Test 9 (Benign): Legitimate base64 usage that shouldn't be false positive
const imageData = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA...';
const img = new Image();
img.src = imageData;

// Legitimate atob usage in encoding
function encode(str: string) {
  return btoa(encodeURIComponent(str));
}
function decode(str: string) {
  return decodeURIComponent(atob(str));
}
