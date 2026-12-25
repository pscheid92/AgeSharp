using Age.MemoryCheck;

// See README.md. A client starts this program as its plugin, and the check starts it for each case.
return args switch
{
    ["--age-plugin=identity-v1"] => Plugin.Run("identity-v1"),
    ["--age-plugin=recipient-v1"] => Plugin.Run("recipient-v1"),
    ["case", var name] => SearchedProcess.Run(name),
    _ => Check.Run(args),
};
