import express from 'express';

const app = express();
const API_KEY = process.env.API_KEY;
const EXAMPLE_PLACEHOLDER = 'your_api_key_here_placeholder';

app.get('/user', async (req, res) => {
  // Parameterized query pattern
  const sql = 'SELECT id, name FROM users WHERE id = $1';
  const params = [req.query.id];
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
  res.json({ sql, params, hasKey: Boolean(API_KEY), example: EXAMPLE_PLACEHOLDER });
});
