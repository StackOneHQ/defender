/** True for values a string walk can't fully read: anything but a primitive, an array of indexed items, or a plain object with only enumerable string keys. */
export function isUnreadable(value: unknown): boolean {
	if (typeof value === "function" || typeof value === "symbol") return true;
	if (value === null || typeof value !== "object") return false;
	// An array is read by index; any other own property would go unread.
	if (Array.isArray(value)) return Reflect.ownKeys(value).some((k) => k !== "length" && !isArrayIndex(k));
	const proto = Object.getPrototypeOf(value);
	if (proto !== Object.prototype && proto !== null) return true;
	return Reflect.ownKeys(value).length !== Object.keys(value).length;
}

// A canonical array index: "0" or no leading zero, below 2^32 - 1.
function isArrayIndex(key: string | symbol): boolean {
	return typeof key === "string" && /^(0|[1-9]\d*)$/.test(key) && Number(key) < 4294967295;
}
