using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace TokenTimer.CertOps.Qualification
{
    // Standard input and output belong to the protected readback adapter.
    // The witness keeps the two original query handles across the loss event.
    internal static class StoreProcessWitness
    {
        private const int FrameLimit = 8192;
        private const int BindTimeoutMs = 15000;
        private const int InterruptionTimeoutMs = 600000;
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = FrameLimit };

        private static Dictionary<string, object> ReadFrame(int timeoutMs, params string[] required)
        {
            var read = Task.Run(() => {
                var text = new StringBuilder();
                while (text.Length < FrameLimit)
                {
                    int ch = Console.In.Read();
                    if (ch == '\n') return text.ToString();
                    if (ch < 0) throw new EndOfStreamException();
                    text.Append((char)ch);
                }
                throw new InvalidDataException("Oversized frame");
            });
            if (!read.Wait(timeoutMs)) throw new TimeoutException("Witness input timed out");
            return RequireFields(Json.DeserializeObject(read.Result), required);
        }

        private static Dictionary<string, object> RequireFields(object raw, params string[] required)
        {
            var fields = raw as Dictionary<string, object>;
            if (fields == null || fields.Count != required.Length) throw new InvalidDataException();
            foreach (var key in required)
            {
                if (!fields.ContainsKey(key)) throw new InvalidDataException();
            }
            return fields;
        }

        private static string ReadString(Dictionary<string, object> fields, string key)
        {
            var value = fields[key] as string;
            if (String.IsNullOrEmpty(value)) throw new InvalidDataException();
            return value;
        }

        private static int ReadPositiveInt(Dictionary<string, object> fields, string key)
        {
            if (!(fields[key] is int) || (int)fields[key] <= 0) throw new InvalidDataException();
            return (int)fields[key];
        }

        private static string ReadHex(Dictionary<string, object> fields, string key, int length)
        {
            var value = ReadString(fields, key);
            if (value.Length != length || !Regex.IsMatch(value, "\\A[0-9a-f]+\\z")) throw new InvalidDataException();
            return value;
        }

        private static long ReadFileTime(Dictionary<string, object> fields, string key)
        {
            var result = Int64.Parse(ReadHex(fields, key, 16), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            if (result <= 0) throw new InvalidDataException();
            return result;
        }

        private static string FileTime(long value)
        {
            return value.ToString("x16", CultureInfo.InvariantCulture);
        }

        private static object ProcessFacts(OriginalStoreProcesses.ProcessLifetime process, long exit)
        {
            return new { pid = process.Pid, createdFileTime = FileTime(process.CreationFileTime),
                exitedFileTime = FileTime(exit), image = process.Image };
        }

        private static void Emit(object value)
        {
            Console.WriteLine(Json.Serialize(value));
            Console.Out.Flush();
        }

        public static int Main(string[] args)
        {
            if (args.Length != 0 || !Environment.Is64BitProcess || !Console.IsInputRedirected || !Console.IsOutputRedirected)
                return 2;
            Console.InputEncoding = new UTF8Encoding(false, true);
            Console.OutputEncoding = new UTF8Encoding(false, true);
            try
            {
                var bind = ReadFrame(BindTimeoutMs, "type", "candidateArchiveSha256", "captureId", "observationRunId", "host", "worker");
                if (ReadString(bind, "type") != "bind") throw new InvalidDataException();
                var candidateArchiveSha256 = ReadHex(bind, "candidateArchiveSha256", 64);
                var captureId = ReadHex(bind, "captureId", 32);
                var observationRunId = ReadHex(bind, "observationRunId", 32);
                var host = RequireFields(bind["host"], "pid", "createdFileTime", "image");
                var worker = RequireFields(bind["worker"], "pid", "createdFileTime", "image");
                using (var pair = new OriginalStoreProcesses(ReadPositiveInt(host, "pid"), ReadFileTime(host, "createdFileTime"),
                    ReadString(host, "image"), ReadPositiveInt(worker, "pid"), ReadFileTime(worker, "createdFileTime"), ReadString(worker, "image")))
                {
                    long armedAt = OriginalStoreProcesses.CurrentFileTime();
                    Emit(new { type = "armed", candidateArchiveSha256, captureId, observationRunId, armedFileTime = FileTime(armedAt) });
                    var wait = ReadFrame(InterruptionTimeoutMs, "type", "interruptionFileTime", "timeoutMs");
                    if (ReadString(wait, "type") != "wait") throw new InvalidDataException();
                    var interruption = ReadFileTime(wait, "interruptionFileTime");
                    if (interruption < armedAt) throw new InvalidDataException();
                    var proof = pair.WaitForExit(interruption, ReadPositiveInt(wait, "timeoutMs"));
                    Emit(new { type = "exits", candidateArchiveSha256, captureId, observationRunId,
                        interruptionFileTime = FileTime(interruption), handles = new {
                            host = ProcessFacts(proof.Host, proof.HostExitFileTime),
                            worker = ProcessFacts(proof.Worker, proof.WorkerExitFileTime),
                        } });
                }
                return 0;
            }
            catch
            {
                Console.Error.WriteLine("STORE_PROCESS_WITNESS_REFUSED");
                return 1;
            }
        }
    }
}
