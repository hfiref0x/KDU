/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2024 - 2026
*
*  TITLE:       PROGRAM.CS
*
*  VERSION:     1.01
*
*  DATE:        20 Dec 2026
*
*  SPC entrypoint, KDU helper module
* 
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

using SiPolicyChecker;
using System.Xml.Serialization;

class Program
{
    //
    // Program exit codes.
    //
    private const int ExitCodeNoMatches = 0;
    private const int ExitCodeMatchesFound = 1;
    private const int ExitCodeError = 2;
    static int Main(string[] args)
    {
        string providersPath = "Providers.xml";
        string siPolicyPath = "SiPolicy.xml";
        CProviders? providers;
        CSiPolicy? policy;

        // Process command line arguments
        if (args.Length >= 1)
            providersPath = args[0];

        if (args.Length >= 2)
            siPolicyPath = args[1];

        if (args.Length == 0)
        {
            Console.WriteLine("Using default paths. To specify files: Program.exe [ProvidersXmlOrCsvPath] [SiPolicyXmlPath]");
            Console.WriteLine("Exit codes: 0 = no matches, 1 = matches found, 2 = error.");
        }

        try
        {
            if (string.Equals(Path.GetExtension(providersPath), ".csv", StringComparison.OrdinalIgnoreCase))
            {
                providers = CProviderCSV.Load(providersPath);
            }
            else
            {
                using (var fs = new FileStream(providersPath, FileMode.Open))
                {
                    var serializer = new XmlSerializer(typeof(CProviders));
                    providers = serializer.Deserialize(fs) as CProviders;
                }
            }

            using (var fs = new FileStream(siPolicyPath, FileMode.Open))
            {
                var serializer = new XmlSerializer(typeof(CSiPolicy));
                policy = serializer.Deserialize(fs) as CSiPolicy;
            }

            if (providers?.Drivers == null || policy?.FileRules?.Deny == null)
            {
                Console.WriteLine("Error: Failed to load input files or they contain no relevant data.");
                return ExitCodeError;
            }

            var denyHashes = policy.FileRules.Deny
                .Where(d => !string.IsNullOrEmpty(d.Hash))
                .Select(d => d.Hash!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            Console.WriteLine($"SiPolicy version {policy.VersionEx}");
            Console.WriteLine("==============================================================================\r\n");

            bool matchesFound = false;
            foreach (var driver in providers.Drivers)
            {
                bool isMatch = false;

                if (driver.Hashes != null)
                {
                    // Check if any hash matches a deny hash
                    if (!string.IsNullOrEmpty(driver.Hashes.PageSHA1) &&
                        denyHashes.Contains(driver.Hashes.PageSHA1))
                    {
                        isMatch = true;
                    }
                    else if (!string.IsNullOrEmpty(driver.Hashes.PageSHA256) &&
                        denyHashes.Contains(driver.Hashes.PageSHA256))
                    {
                        isMatch = true;
                    }
                    else if (!string.IsNullOrEmpty(driver.Hashes.AuthenticodeSHA1) &&
                        denyHashes.Contains(driver.Hashes.AuthenticodeSHA1))
                    {
                        isMatch = true;
                    }
                    else if (!string.IsNullOrEmpty(driver.Hashes.FileSHA1) &&
                        denyHashes.Contains(driver.Hashes.FileSHA1))
                    {
                        isMatch = true;
                    }
                }

                if (isMatch)
                {
                    matchesFound = true;
                    Console.WriteLine($"Match found for Driver ID: {driver.Id}");
                    Console.WriteLine($"Codebase: {driver.Codebase}");
                    Console.WriteLine($"CVEs: {driver.CVEs}");
                    Console.WriteLine($"Page SHA1: {driver.Hashes?.PageSHA1}");
                    Console.WriteLine($"Page SHA256: {driver.Hashes?.PageSHA256}");
                    Console.WriteLine($"Authenticode SHA1: {driver.Hashes?.AuthenticodeSHA1}");
                    Console.WriteLine($"File SHA1: {driver.Hashes?.FileSHA1}");
                    Console.WriteLine("==============================================================================\r\n");
                }
            }

            if (!matchesFound)
            {
                Console.WriteLine("No matches found between the provider data and SiPolicy.xml deny rules.");
                return ExitCodeNoMatches;
            }

            return ExitCodeMatchesFound;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error processing files: {ex.Message}");
            return ExitCodeError;
        }
    }
}
