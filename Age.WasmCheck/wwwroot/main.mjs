// Starts Program.cs in Node and passes on its exit code.
import { dotnet } from './_framework/dotnet.js';

const { runMain } = await dotnet.create();
process.exit(await runMain());
