"""Select actual multi-release class bytes before JaCoCo report analysis."""
from __future__ import annotations

import base64
import hashlib
import re
import zipfile
from pathlib import Path
from subprocess import CompletedProcess

from fbv3.core.jvm.java_tools import command as analysis_java, jar_view_args

REPORT_SOURCE = r'''import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.jar.*;
import java.util.zip.*;
import org.jacoco.cli.internal.core.analysis.*;
import org.jacoco.cli.internal.core.tools.ExecFileLoader;
import org.jacoco.cli.internal.report.*;
import org.jacoco.cli.internal.report.xml.XMLFormatter;
public final class Fbv3CoverageReport {
 static long bytes=0, receiptBytes=0; static int classes=0;
 static Analyzer analyzer; static PrintWriter selected;
 static Runtime.Version version;
 static void analyze(InputStream in,String location) throws Exception {
  byte[] data=in.readNBytes(4194305); bytes+=data.length;
  if(data.length>4194304 || bytes>536870912 || ++classes>100000)
   throw new IOException("coverage class inventory size limit");
  analyzer.analyzeClass(data,location);
  String name=Base64.getEncoder().encodeToString(location.getBytes(java.nio.charset.StandardCharsets.UTF_8));
  String row="C\t"+name+"\t"+HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
  receiptBytes+=row.length()+1;
  if(location.length()>8192 || receiptBytes>67108864) throw new IOException("coverage receipt size limit");
  selected.println(row);
 }
 static void scan(Path path) throws Exception {
  if(Files.isDirectory(path)) {
   Path versioned=path.resolve("META-INF/versions");
   try(var files=Files.walk(path)) {
    for(Path file:(Iterable<Path>)files.filter(p->p.toString().endsWith(".class")&&!p.startsWith(versioned))::iterator)
     if(Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))
      try(var in=Files.newInputStream(file)){analyze(in,file.toString());}
   }
  } else if(path.toString().endsWith(".class")) {
   try(var in=Files.newInputStream(path)){analyze(in,path.toString());}
  } else {
   try(JarFile jar=new JarFile(path.toFile(),true,ZipFile.OPEN_READ,version)) {
    for(JarEntry entry:(Iterable<JarEntry>)jar.versionedStream().filter(e->!e.isDirectory()
        &&e.getName().endsWith(".class")&&!e.getName().startsWith("META-INF/versions/"))::iterator)
     try(var in=jar.getInputStream(entry)){analyze(in,path+"!/"+entry.getRealName());}
   }
  }
 }
 public static void main(String[] args) throws Exception {
  int target=Integer.parseInt(System.getProperty("fbv3.targetJavaVersion",Integer.toString(Runtime.version().feature())));
  version=Runtime.Version.parse(Integer.toString(Math.min(target,JarFile.runtimeVersion().feature())));
  ExecFileLoader loader=new ExecFileLoader();loader.load(new File(args[0]));
  CoverageBuilder coverage=new CoverageBuilder();
  analyzer=new Analyzer(loader.getExecutionDataStore(),coverage);
  try(var writer=new PrintWriter(Files.newBufferedWriter(Paths.get(args[2])))) {
   selected=writer;selected.println("V\t"+System.getProperty("fbv3.targetJavaVersion",Runtime.version().toString())+"\t"+version.feature());
   for(int i=3;i<args.length;i++) scan(Paths.get(args[i]));
   selected.println("Z\t"+classes+"\t"+bytes);
  }
  if(!coverage.getNoMatchClasses().isEmpty())
   throw new IOException("JaCoCo class bytes differ from the executed JVM: "+
       coverage.getNoMatchClasses().stream().limit(20).map(IClassCoverage::getName).toList());
  try(var output=Files.newOutputStream(Paths.get(args[1]))) {
   IReportVisitor visitor=new XMLFormatter().createVisitor(output);
   visitor.visitInfo(loader.getSessionInfoStore().getInfos(),loader.getExecutionDataStore().getContents());
   visitor.visitBundle(coverage.getBundle("FBv3"),new MultiSourceFileLocator(4));
   visitor.visitEnd();
  }
 }
}'''


def needs_runtime_view(paths: list[Path]) -> bool:
    for path in paths:
        if path.is_dir():
            if (path / "META-INF/versions").is_dir():
                return True
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                if any(name.startswith("META-INF/versions/") and name.endswith(".class") for name in archive.namelist()):
                    return True
    return False


def command(recipe: dict, build: Path, output: Path, guest_output: str, label: str,
            *, compiled_tools: str = "") -> list[str]:
    paths = [build / name for name in recipe["project_classes"]]
    selected = ["/out/" + name for name in recipe["project_classes"]]
    execution, xml = guest_output + "/" + label + ".exec", guest_output + "/" + label + ".xml"
    if needs_runtime_view(paths):
        classpath = "/opt/jazzer/jacococli.jar"
        if compiled_tools:
            classpath += ":" + compiled_tools + "/classes"
            main = "Fbv3CoverageReport"
        else:
            (output / "Fbv3CoverageReport.java").write_text(REPORT_SOURCE, encoding="utf-8")
            main = guest_output + "/Fbv3CoverageReport.java"
        return analysis_java([*jar_view_args(recipe), "-Xmx768m", "-XX:ActiveProcessorCount=1", "-cp", classpath,
            main, execution, xml,
            guest_output + "/" + label + "-classfiles.tsv", *selected], target_version=True)
    return ["java", "-jar", "/opt/jazzer/jacococli.jar", "report", execution,
            *(arg for path in selected for arg in ("--classfiles", path)), "--xml", xml]


def error(result: CompletedProcess) -> str:
    """The pinned JaCoCo CLI can exit successfully with wrong class bytes."""
    output = (result.stdout + result.stderr).decode(errors="replace")
    mismatch = "[WARN] Some classes do not match with execution data." in output
    if mismatch:
        return "JaCoCo class bytes differ from the executed JVM:\n" + output[-3000:]
    if result.returncode:
        return "JaCoCo report exited " + str(result.returncode) + ":\n" + output[-3000:]
    return ""


def selection(path: Path) -> dict:
    """Bind a complete runtime class-selection receipt to coverage evidence."""
    if not path.is_file():
        return {}
    with path.open("rb") as stream:
        data = stream.read(67108865)
    if len(data) > 67108864:
        raise ValueError("coverage class-selection receipt is too large")
    lines = data.decode("ascii").splitlines()
    if len(lines) < 2 or not re.fullmatch(r"V\t[0-9]+\t[0-9]+", lines[0]):
        raise ValueError("coverage class-selection receipt has no target JDK")
    footer = lines[-1].split("\t")
    if len(footer) != 3 or footer[0] != "Z" or not all(value.isdecimal() for value in footer[1:]):
        raise ValueError("coverage class-selection receipt is incomplete")
    for line in lines[1:-1]:
        fields = line.split("\t")
        if len(fields) != 3 or fields[0] != "C" or not re.fullmatch(r"[0-9a-f]{64}", fields[2]):
            raise ValueError("coverage class-selection receipt contains an invalid class")
        base64.b64decode(fields[1], validate=True).decode("utf-8")
    if int(footer[1]) != len(lines) - 2:
        raise ValueError("coverage class-selection receipt count differs")
    return {"format": "fbv3-jvm-class-selection-v1", "target_java": int(lines[0].split("\t")[1]),
            "jar_version": int(lines[0].split("\t")[2]),
            "classes": int(footer[1]), "class_bytes": int(footer[2]), "sha256": hashlib.sha256(data).hexdigest()}
