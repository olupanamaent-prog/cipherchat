// Starts an in-process PGlite database behind a Postgres socket for tests.
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';

const db = await PGlite.create();
const server = new PGLiteSocketServer({ db, port: 0, host: '127.0.0.1', maxConnections: 8 });
await server.start();
process.stdout.write(`PGREADY ${server.getServerConn()}\n`);

const stop = async () => {
  try {
    await server.stop();
  } catch {
    /* ignore */
  }
  try {
    await db.close();
  } catch {
    /* ignore */
  }
  process.exit(0);
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
