"""Exercise a blind model finding through the unchanged Spring HTTP application."""
import json
import os
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.reproduction import copy_dependencies, dependency_inventory
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker

PROGRAM = '''import java.net.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import jakarta.servlet.Filter;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.samples.petclinic.PetClinicApplication;
public final class App {
 public static void main(String[] args) throws Throwable {
  byte[] input=Files.readAllBytes(Paths.get(args[0]));
  int page=ByteBuffer.wrap(input).getInt();
  String lastName=new String(input,4,input.length-4,StandardCharsets.UTF_8);
  AtomicReference<Throwable> observed=new AtomicReference<>();
  SpringApplication application=new SpringApplication(PetClinicApplication.class);
  application.addInitializers(context -> {
   Filter observer=(request,response,chain)->{
    try {chain.doFilter(request,response);}
    catch(java.io.IOException|jakarta.servlet.ServletException|RuntimeException|Error failure){
     observed.compareAndSet(null,failure);throw failure;
    }
   };
   FilterRegistrationBean<Filter> registration=new FilterRegistrationBean<>(observer);
   registration.setOrder(Integer.MIN_VALUE);
   context.getBeanFactory().registerSingleton("fbv3ObservedHttpFailure",registration);
  });
  int status;
  try(ConfigurableApplicationContext context=application.run("--server.address=127.0.0.1",
      "--server.port=0","--spring.main.banner-mode=off","--spring.jmx.enabled=false")) {
   int port=((ServletWebServerApplicationContext)context).getWebServer().getPort();
   URL address=new URL("http://127.0.0.1:"+port+"/owners?page="+page+"&lastName="+
       URLEncoder.encode(lastName,StandardCharsets.UTF_8));
   HttpURLConnection connection=(HttpURLConnection)address.openConnection();
   connection.setConnectTimeout(10000);connection.setReadTimeout(10000);
   status=connection.getResponseCode();connection.disconnect();
   System.out.println("HTTP_STATUS="+status);
  }
  Throwable failure=observed.get();
  while(failure!=null&&!failure.getClass().getName().equals("org.springframework.dao.InvalidDataAccessApiUsageException"))
   failure=failure.getCause();
  if(failure!=null)throw failure;
  if(status>=500)System.exit(2);
 }
}'''


def test_real_petclinic_pagination_fault_reaches_http_and_ordinary_java(tmp_path):
    selected = os.environ.get("FBV3_TEST_PETCLINIC_PAGINATION_RUN")
    if not selected:
        pytest.skip("set the original Petclinic/Qwen build-recovery run")
    root = Path(selected).resolve()
    source = root / "source"
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "1a87d2987d2cb7bd4247859db286b068cad1c40c" and not metadata["source_dirty"]
    finding = root / "results/findings/jvm-e31d31d642cf8e3d"
    trigger = finding / "crash_input.bin"
    assert trigger.read_bytes() == bytes.fromhex("7fffffff")
    expected = replay.saved_fault(finding)
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    output = root / "lg/jvm/out/address"
    bundle = tmp_path / "reproducer"
    write_reproducer_sources(bundle, '''mkdir -p "$FBV3_OUTPUT/classes"
find "$FBV3_SOURCE/src/main/java" -name '*.java' -print > "$FBV3_OUTPUT/sources.list"
javac --release 17 -parameters -g -cp "$FBV3_BUNDLE/dependencies/lib/*" -d "$FBV3_OUTPUT/classes" @"$FBV3_OUTPUT/sources.list"
javac --release 17 -parameters -g -cp "$FBV3_OUTPUT/classes:$FBV3_BUNDLE/dependencies/lib/*" -d "$FBV3_OUTPUT/classes" "$FBV3_BUNDLE/App.java"''',
        'exec java -Xmx1536m -XX:ActiveProcessorCount=2 -Dspring.devtools.restart.enabled=false -cp "$FBV3_OUTPUT/classes:$FBV3_SOURCE/src/main/resources:$FBV3_BUNDLE/dependencies/lib/*" App "$FBV3_INPUT"',
        {"App.java": PROGRAM})
    inventory = dependency_inventory(output, runtime)
    copy_dependencies(bundle, output, runtime, list(inventory))
    assert prepare_reproducer_bundle(bundle, trigger)
    positive = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=bundle,
        out=tmp_path / "positive", expected=expected, timeout_s=180, memory_mb=3072, cpus=2)
    assert positive["phase"] == "run" and positive["matched"] and positive["exit_code"] == 1, positive
    assert "HTTP_STATUS=500" in (tmp_path / "positive/stdout.log").read_text()
    (tmp_path / "ordinary").write_bytes(bytes.fromhex("00000001"))
    negative = docker.run_container(["docker", "run", "--rm", "--network", "none",
        *docker.resource_args(3072, 2, 256), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path / "positive/build/classes", "/classes", "ro"),
        *docker.bind_mount(source / "src/main/resources", "/resources", "ro"),
        *docker.bind_mount(bundle / "dependencies/lib", "/dependencies", "ro"),
        *docker.bind_mount(tmp_path / "ordinary", "/input", "ro"),
        "--entrypoint", "bash", runtime["image"], "-lc",
        "exec java -Xmx1536m -XX:ActiveProcessorCount=2 -Dspring.devtools.restart.enabled=false "
        "-cp '/classes:/resources:/dependencies/*' App /input"], timeout=90)
    (tmp_path / "negative.log").write_bytes(negative.stdout + negative.stderr)
    assert negative.returncode == 0 and b"HTTP_STATUS=200" in negative.stdout, (negative.stdout + negative.stderr).decode(errors="replace")[-3000:]
    save(tmp_path / "control.json", {"source": metadata, "image": runtime["image"],
        "input_sha256": digest(trigger), "dependencies": inventory, "ordinary_http_positive": positive,
        "ordinary_http_negative": {"exit_code": negative.returncode, "status": 200,
                                   "log_sha256": digest(tmp_path / "negative.log")}})
