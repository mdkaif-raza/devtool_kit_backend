require('dotenv').config();
const app = require('./src/app');
const connectDB = require('./src/config/db');

const PORT = Number(process.env.PORT) || 5000;

async function startServer() {
  await connectDB();

  app.listen(PORT, () => {
    console.log(`DevKit API Request Builder backend running on http://localhost:${PORT}`);
  });
}

startServer();
