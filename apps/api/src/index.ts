import { createDatabase } from './db/index.js';
import { createApp } from './server.js';

const PORT = Number(process.env.PORT ?? 4000);
const db = createDatabase();
const { app } = createApp(db);

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[sentinel-api] Listening on http://0.0.0.0:${PORT}`);
});
