// Echoes what a script receives. Returning a plain object answers with JSON.
export default function (request) {
  return {
    method: request.method,
    path: request.path,
    rest: request.rest,
    query: request.query,
    userAgent: request.headers.get('user-agent'),
    ip: request.ip,
  };
}
