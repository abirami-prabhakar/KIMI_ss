import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type { ScanReport, Severity } from "./types";

export type TwinNodeKind = "repository" | "component" | "finding" | "control";

export interface TwinNodeInfo {
  id: string;
  kind: TwinNodeKind;
  label: string;
  detail: string;
  risk?: number;
  severity?: Severity;
  status?: string;
  mitigated?: boolean;
}

interface TwinSceneProps {
  report: ScanReport;
  mode: "current" | "remediated";
  attackActive: boolean;
  onSelect: (node: TwinNodeInfo) => void;
}

interface GraphNode extends TwinNodeInfo {
  position: THREE.Vector3;
  color: number;
  size: number;
}

interface GraphEdge {
  from: string;
  to: string;
  attack: boolean;
  mitigated: boolean;
}

const severityColors: Record<Severity, number> = {
  critical: 0xff6472,
  high: 0xff9563,
  medium: 0xffca6e,
  low: 0x5de1c1,
  info: 0x8f9dff,
};

export default function TwinScene({ report, mode, attackActive, onSelect }: TwinSceneProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const selectRef = useRef(onSelect);
  const attackRef = useRef(attackActive);
  const [hover, setHover] = useState<{ label: string; kind: TwinNodeKind; x: number; y: number }>();
  const [sceneError, setSceneError] = useState<string>();

  useEffect(() => { selectRef.current = onSelect; }, [onSelect]);
  useEffect(() => { attackRef.current = attackActive; }, [attackActive]);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const probe = document.createElement("canvas");
    if (!probe.getContext("webgl2") && !probe.getContext("webgl")) {
      setSceneError("WebGL is unavailable. Enable hardware acceleration to explore the 3D twin.");
      return;
    }
    setSceneError(undefined);

    const { nodes, edges } = buildGraph(report, mode);
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x070b13, 0.027);
    const camera = new THREE.PerspectiveCamera(46, 1, 0.1, 220);
    camera.position.set(0, 15, 32);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.8));
    renderer.setClearColor(0x070b13, 0);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;
    host.appendChild(renderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.055;
    controls.minDistance = 11;
    controls.maxDistance = 62;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.35;
    controls.target.set(0, 1, 0);

    scene.add(new THREE.HemisphereLight(0xa8e9ff, 0x080b16, 1.4));
    const keyLight = new THREE.PointLight(0x5de1c1, 28, 65);
    keyLight.position.set(8, 15, 10);
    scene.add(keyLight);
    const threatLight = new THREE.PointLight(0xff6b61, 12, 45);
    threatLight.position.set(-15, 7, -8);
    scene.add(threatLight);

    const grid = new THREE.GridHelper(58, 29, 0x254d67, 0x17283b);
    grid.position.y = -7.5;
    (grid.material as THREE.Material).transparent = true;
    (grid.material as THREE.Material).opacity = 0.36;
    scene.add(grid);

    const rings = new THREE.Group();
    [7.5, 13.5, 20].forEach((radius, index) => {
      const geometry = new THREE.RingGeometry(radius - .015, radius + .015, 128);
      const material = new THREE.MeshBasicMaterial({ color: index === 2 ? 0x365976 : 0x24445d, transparent: true, opacity: .45, side: THREE.DoubleSide });
      const ring = new THREE.Mesh(geometry, material);
      ring.rotation.x = -Math.PI / 2;
      ring.position.y = -7.42;
      rings.add(ring);
    });
    scene.add(rings);

    const nodeMeshes: THREE.Object3D[] = [];
    const meshById = new Map<string, THREE.Object3D>();
    const materialPulse: Array<{ material: THREE.MeshStandardMaterial; base: number; offset: number }> = [];

    for (const node of nodes) {
      const geometry = geometryFor(node.kind, node.size);
      const material = new THREE.MeshStandardMaterial({
        color: node.color,
        emissive: node.color,
        emissiveIntensity: node.kind === "finding" ? .5 : .25,
        roughness: .35,
        metalness: .25,
        transparent: true,
        opacity: node.mitigated ? .3 : .94,
      });
      const mesh = new THREE.Mesh(geometry, material);
      mesh.position.copy(node.position);
      mesh.userData.node = node;
      mesh.userData.baseScale = node.size;
      scene.add(mesh);
      nodeMeshes.push(mesh);
      meshById.set(node.id, mesh);
      materialPulse.push({ material, base: material.emissiveIntensity, offset: Math.random() * Math.PI * 2 });

      if (node.kind === "repository") {
        const halo = new THREE.Mesh(
          new THREE.TorusGeometry(node.size * 1.45, .035, 8, 80),
          new THREE.MeshBasicMaterial({ color: 0x5de1c1, transparent: true, opacity: .6 }),
        );
        halo.rotation.x = Math.PI / 2;
        mesh.add(halo);
      }
    }

    const attackSegments: Array<{ from: THREE.Vector3; to: THREE.Vector3; mitigated: boolean; phase: number }> = [];
    for (const edge of edges) {
      const from = meshById.get(edge.from)?.position;
      const to = meshById.get(edge.to)?.position;
      if (!from || !to) continue;
      const geometry = new THREE.BufferGeometry().setFromPoints([from, to]);
      const color = edge.attack ? (edge.mitigated ? 0x365c61 : 0xd16762) : 0x3b7292;
      const material = new THREE.LineBasicMaterial({ color, transparent: true, opacity: edge.attack ? (edge.mitigated ? .16 : .5) : .34 });
      scene.add(new THREE.Line(geometry, material));
      if (edge.attack) attackSegments.push({ from, to, mitigated: edge.mitigated, phase: Math.random() });
    }

    const particles: Array<{ mesh: THREE.Mesh; edge: typeof attackSegments[number]; speed: number }> = [];
    for (const edge of attackSegments) {
      const mesh = new THREE.Mesh(
        new THREE.SphereGeometry(.11, 10, 10),
        new THREE.MeshBasicMaterial({ color: edge.mitigated ? 0x4b796b : 0xff9b66, transparent: true, opacity: edge.mitigated ? .2 : .95 }),
      );
      scene.add(mesh);
      particles.push({ mesh, edge, speed: .1 + Math.random() * .09 });
    }

    const starsGeometry = new THREE.BufferGeometry();
    const starPositions = new Float32Array(240 * 3);
    for (let index = 0; index < 240; index += 1) {
      const radius = 18 + Math.random() * 35;
      const angle = Math.random() * Math.PI * 2;
      starPositions[index * 3] = Math.cos(angle) * radius;
      starPositions[index * 3 + 1] = -4 + Math.random() * 28;
      starPositions[index * 3 + 2] = Math.sin(angle) * radius;
    }
    starsGeometry.setAttribute("position", new THREE.BufferAttribute(starPositions, 3));
    scene.add(new THREE.Points(starsGeometry, new THREE.PointsMaterial({ color: 0x70b9e6, size: .045, transparent: true, opacity: .6 })));

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let hovered: THREE.Object3D | undefined;
    let targetPosition: THREE.Vector3 | undefined;

    function raycast(event: PointerEvent) {
      const rectangle = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rectangle.left) / rectangle.width) * 2 - 1;
      pointer.y = -((event.clientY - rectangle.top) / rectangle.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      return raycaster.intersectObjects(nodeMeshes, false)[0];
    }

    function onMove(event: PointerEvent) {
      const intersection = raycast(event);
      if (hovered && hovered !== intersection?.object) hovered.scale.setScalar(1);
      hovered = intersection?.object;
      renderer.domElement.style.cursor = hovered ? "pointer" : "grab";
      if (hovered) {
        hovered.scale.setScalar(1.18);
        const node = hovered.userData.node as GraphNode;
        const rectangle = renderer.domElement.getBoundingClientRect();
        setHover({ label: node.label, kind: node.kind, x: event.clientX - rectangle.left + 13, y: event.clientY - rectangle.top + 13 });
      } else setHover(undefined);
    }

    function onClick(event: PointerEvent) {
      const intersection = raycast(event);
      if (!intersection) return;
      const node = intersection.object.userData.node as GraphNode;
      selectRef.current(node);
      targetPosition = node.position.clone();
      controls.autoRotate = false;
    }
    renderer.domElement.addEventListener("pointermove", onMove);
    renderer.domElement.addEventListener("pointerleave", () => setHover(undefined));
    renderer.domElement.addEventListener("click", onClick);

    const resizeObserver = new ResizeObserver(() => {
      const width = host.clientWidth;
      const height = host.clientHeight;
      if (!width || !height) return;
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height, false);
    });
    resizeObserver.observe(host);

    const timer = new THREE.Timer();
    timer.connect(document);
    let animationFrame = 0;
    const animate = (timestamp?: number) => {
      timer.update(timestamp);
      const elapsed = timer.getElapsed();
      controls.update();
      if (targetPosition) {
        controls.target.lerp(targetPosition, .075);
        if (controls.target.distanceTo(targetPosition) < .03) targetPosition = undefined;
      }
      nodeMeshes.forEach((mesh, index) => {
        mesh.rotation.y += mesh.userData.node.kind === "finding" ? .007 : .002;
        mesh.position.y += Math.sin(elapsed * .8 + index) * .0007;
      });
      materialPulse.forEach((item) => { item.material.emissiveIntensity = item.base + Math.sin(elapsed * 1.8 + item.offset) * .1; });
      particles.forEach((particle, index) => {
        const progress = attackRef.current ? (elapsed * particle.speed + particle.edge.phase) % 1 : 0;
        particle.mesh.visible = attackRef.current;
        particle.mesh.position.lerpVectors(particle.edge.from, particle.edge.to, progress);
        particle.mesh.scale.setScalar(.75 + Math.sin(elapsed * 5 + index) * .2);
      });
      renderer.render(scene, camera);
      animationFrame = requestAnimationFrame(animate);
    };
    animate();

    return () => {
      cancelAnimationFrame(animationFrame);
      timer.dispose();
      resizeObserver.disconnect();
      controls.dispose();
      renderer.dispose();
      scene.traverse((object) => {
        if (object instanceof THREE.Mesh || object instanceof THREE.Line || object instanceof THREE.Points) {
          object.geometry.dispose();
          const materials = Array.isArray(object.material) ? object.material : [object.material];
          materials.forEach((material) => material.dispose());
        }
      });
      if (renderer.domElement.parentElement === host) host.removeChild(renderer.domElement);
    };
  }, [report, mode]);

  return <div className="twinCanvas" ref={hostRef}>
    {sceneError && <div className="webglFallback"><strong>3D renderer unavailable</strong><p>{sceneError}</p></div>}
    {hover && <div className="twinTooltip" style={{ left: hover.x, top: hover.y }}><span>{hover.kind}</span><strong>{hover.label}</strong></div>}
    <div className="canvasHint"><span>Drag to orbit</span><i /> <span>Scroll to zoom</span><i /> <span>Click to inspect</span></div>
  </div>;
}

function geometryFor(kind: TwinNodeKind, size: number): THREE.BufferGeometry {
  if (kind === "repository") return new THREE.IcosahedronGeometry(size, 1);
  if (kind === "finding") return new THREE.OctahedronGeometry(size, 0);
  if (kind === "control") return new THREE.TorusGeometry(size * .75, size * .22, 8, 22);
  return new THREE.SphereGeometry(size, 18, 18);
}

function buildGraph(report: ScanReport, mode: "current" | "remediated"): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const repositoryId = `repository:${report.id}`;
  nodes.push({ id: repositoryId, kind: "repository", label: report.repository_name, detail: `${report.components.length} components · ${report.findings.length} findings`, risk: report.summary.maximum_risk, position: new THREE.Vector3(0, 0, 0), color: 0x5de1c1, size: 1.35 });

  const components = report.components.slice(0, 34);
  components.forEach((component, index) => {
    const angle = index / Math.max(1, components.length) * Math.PI * 2;
    const radius = 7.2 + (index % 3) * 1.35;
    const id = `component:${component.id}`;
    nodes.push({
      id, kind: "component", label: component.name, detail: `${component.ecosystem} ${component.version} · ${component.direct ? "direct" : "transitive"}`,
      status: component.direct ? "Direct dependency" : "Transitive dependency",
      position: new THREE.Vector3(Math.cos(angle) * radius, -1.2 + Math.sin(index * 2.1) * 2.2, Math.sin(angle) * radius), color: component.direct ? 0x6bbcff : 0x507fa8, size: component.direct ? .56 : .38,
    });
    edges.push({ from: id, to: repositoryId, attack: false, mitigated: false });
  });

  const componentByPurl = new Map(components.map((item) => [item.purl, `component:${item.id}`]));
  const validatedFindingIds = new Set(
    report.candidates.filter((candidate) => {
      const validation = report.validations.find((item) => item.candidate_id === candidate.id);
      return mode === "remediated" && validation?.status === "passed" && validation.isolated && validation.checks.dependency_resolution === true;
    }).map((candidate) => candidate.finding_id),
  );

  report.findings.slice(0, 18).forEach((finding, index) => {
    const angle = index / Math.max(1, Math.min(report.findings.length, 18)) * Math.PI * 2 + .22;
    const radius = 14 + (index % 2) * 2.2;
    const mitigated = validatedFindingIds.has(finding.id);
    const id = `finding:${finding.id}`;
    const target = (finding.component_purl && componentByPurl.get(finding.component_purl)) || repositoryId;
    nodes.push({
      id, kind: "finding", label: finding.title, detail: `${finding.severity} · ${finding.reachability.replaceAll("_", " ")}`,
      severity: finding.severity, risk: mitigated ? Math.round(finding.risk_score * .2) : finding.risk_score, status: mitigated ? "Mitigated in simulation" : "Active attack path", mitigated,
      position: new THREE.Vector3(Math.cos(angle) * radius, 2 + Math.sin(index * 1.7) * 4.2, Math.sin(angle) * radius), color: mitigated ? 0x3d7e75 : severityColors[finding.severity], size: .48 + finding.risk_score / 180,
    });
    edges.push({ from: id, to: target, attack: true, mitigated });
  });

  const controls = [
    { label: "Policy gate", detail: "Reference human approval boundary", angle: .4 },
    { label: "Digital twin", detail: "Configured candidate-validation boundary", angle: 2.5 },
    { label: "Runtime watch", detail: "Reference post-release observation boundary", angle: 4.6 },
  ];
  controls.forEach((control, index) => {
    const id = `control:${index}`;
    nodes.push({ id, kind: "control", label: control.label, detail: control.detail, status: "Reference control", position: new THREE.Vector3(Math.cos(control.angle) * 11, 6.5, Math.sin(control.angle) * 11), color: 0xa792ff, size: .65 });
    edges.push({ from: id, to: repositoryId, attack: false, mitigated: false });
  });
  return { nodes, edges };
}
