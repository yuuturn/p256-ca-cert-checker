import { connectCloudflareSocket } from "./cf-connector";
import { createApp } from "./app";

export default createApp(connectCloudflareSocket);
