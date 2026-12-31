import { useState, useEffect } from 'react';
import apiClient from './api/client';

export default function App() {
  const [response, setResponse] = useState('');

  useEffect(() => {
    apiClient.get('/')
      .then((res) => {
        setResponse(res.data);
      })
      .catch((err) => {
        console.error(err);
      });
  }, []);

  return (
    <div>
      <h1>Response from server:</h1>
      <pre>{response}</pre>
    </div>
  );
}