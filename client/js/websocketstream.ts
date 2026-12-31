export interface WebSocketConnection<
	T extends Uint8Array<ArrayBuffer> | string = Uint8Array<ArrayBuffer> | string,
> {
	readable: ReadableStream<T>;
	writable: WritableStream<T>;
	protocol: string;
	extensions: string;
}

export interface WebSocketCloseInfo {
	closeCode?: number;
	reason?: string;
}

export interface WebSocketStreamOptions {
	protocols?: string[];
	signal?: AbortSignal;
}

export class WebSocketStream<
	T extends Uint8Array<ArrayBuffer> | string = Uint8Array<ArrayBuffer> | string,
> {
	readonly url: string;

	readonly opened: Promise<WebSocketConnection<T>>;

	readonly closed: Promise<WebSocketCloseInfo>;

	readonly close: (closeInfo?: WebSocketCloseInfo) => void;

	constructor(url: string, options: WebSocketStreamOptions = {}) {
		if (options.signal?.aborted) {
			throw new DOMException("This operation was aborted", "AbortError");
		}

		this.url = url;

		const ws = new WebSocket(url, options.protocols ?? []);

		ws.binaryType = "arraybuffer";

		const onError = (reject: (error: Error) => void) => (cause: Event) =>
			reject(new Error(`WebSocket connection to ${url} failed`, { cause }));

		const closeWithInfo = ({
			closeCode: code,
			reason,
		}: WebSocketCloseInfo = {}) => ws.close(code, reason);

		let closePromise = this.closed = new Promise<WebSocketCloseInfo>((resolve, reject) => {
			ws.onclose = ({ code, reason }) => {
				resolve({ closeCode: code, reason });
			};
			ws.addEventListener("error", onError(reject));
		});
		// not everyone who opens a stream cares how it closes
		closePromise.catch(() => {});

		this.opened = new Promise((resolve, reject) => {
			ws.onopen = () => {
				resolve({
					readable: new ReadableStream<T>({
						start(controller) {
							ws.onmessage = ({ data }) =>
								controller.enqueue(
									(typeof data === "string"
										? data
										: new Uint8Array(data)) as any
								);
							ws.onerror = onError((error) => controller.error(error));
							closePromise.then(() => { try { controller.close() } catch {} }, () => {})
						},
						cancel: closeWithInfo,
					}),
					writable: new WritableStream<T>({
						write(chunk) {
							ws.send(chunk);
						},
						abort() {
							ws.close();
						},
						close: closeWithInfo,
					}),
					protocol: ws.protocol,
					extensions: ws.extensions,
				});
			};
			ws.addEventListener("error", onError(reject));
		});

		if (options.signal) {
			options.signal.onabort = () => ws.close();
		}

		this.close = closeWithInfo;
	}
}
