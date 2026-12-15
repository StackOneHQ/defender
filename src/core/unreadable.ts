/** True for values a string walk can't fully read: not a primitive, array, or plain object with only enumerable string keys. */
export function isUnreadable(value: unknown): boolean {
	if (typeof value === "function" || typeof value === "symbol") return true;
	if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
	const proto = Object.getPrototypeOf(value);
	if (proto !== Object.prototype && proto !== null) return true;
	return Reflect.ownKeys(value).length !== Object.keys(value).length;
}
