import styles from "./pixel.module.scss";

type Sprite = "surfer" | "terminal" | "disk" | "satellite" | "astronaut";

export default function Pixel({ name, size }: { name: Sprite; size: number }) {
  return (
    <span
      aria-hidden="true"
      className={styles[name]}
      style={{
        display: "inline-block",
        width: size,
        height: size,
        flexShrink: 0,
        background: `url(/pixels/${name}.svg) center / contain no-repeat`,
      }}
    />
  );
}
