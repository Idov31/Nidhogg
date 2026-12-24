// In the client, enter `script`, then run `samples/nidhogg_api_sample.js`.
// Process type 1 lists hidden processes without changing driver state.
const hiddenProcessIds = Nidhogg.listProcesses({ type: 1 });
JSON.stringify({ hiddenProcessIds: hiddenProcessIds });
