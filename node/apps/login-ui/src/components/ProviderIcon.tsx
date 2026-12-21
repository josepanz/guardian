// Íconos de marca de Google y Apple para los botones de ingreso federado. SVG simple en JSX (sin
// estilos en línea ni scripts: la CSP los permite); decorativos, el texto del botón ya dice el nombre.
export type BrandProvider = "google" | "apple";

export function ProviderIcon({ provider }: { readonly provider: BrandProvider }) {
  if (provider === "google") {
    return (
      <svg
        className="gd-provider-icon"
        width="18"
        height="18"
        viewBox="0 0 48 48"
        aria-hidden="true"
        focusable="false"
      >
        <path
          fill="#EA4335"
          d="M24 9.5c3.5 0 6.6 1.2 9.1 3.6l6.8-6.8C35.8 2.4 30.3 0 24 0 14.6 0 6.5 5.4 2.6 13.2l7.9 6.1C12.4 13.6 17.7 9.5 24 9.5z"
        />
        <path
          fill="#4285F4"
          d="M46.5 24.5c0-1.6-.1-3.1-.4-4.5H24v9h12.7c-.6 3-2.3 5.5-4.8 7.2l7.6 5.9c4.4-4.1 7-10.1 7-17.6z"
        />
        <path
          fill="#FBBC05"
          d="M10.5 28.7A14.5 14.5 0 0 1 9.5 24c0-1.6.3-3.2.8-4.7l-7.9-6.1A24 24 0 0 0 0 24c0 3.9.9 7.5 2.6 10.8l7.9-6.1z"
        />
        <path
          fill="#34A853"
          d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.6-5.9c-2.1 1.4-4.9 2.3-8.3 2.3-6.3 0-11.6-4.1-13.5-9.8l-7.9 6.1C6.5 42.6 14.600 48 24 48z"
        />
      </svg>
    );
  }
  return (
    <svg
      className="gd-provider-icon"
      width="18"
      height="18"
      viewBox="0 0 814 1000"
      aria-hidden="true"
      focusable="false"
    >
      <path
        fill="currentColor"
        d="M788.1 340.9c-5.800 4.500-108.2 62.2-108.2 190.5 0 148.400 130.3 200.9 134.2 202.2-.6 3.200-20.700 71.900-68.700 141.900-42.800 61.600-87.500 123.100-155.500 123.100s-85.500-39.500-164-39.500c-76.500 0-103.700 40.800-165.900 40.800s-105.600-57-155.500-127C46.700 790.700 0 663 0 541.800c0-194.400 126.400-297.500 250.800-297.500 66.100 0 121.200 43.400 162.700 43.400 39.500 0 101.100-46 176.300-46 28.500 0 130.900 2.600 198.300 99.200zM554.100 159.400c31.100-36.900 53.100-88.100 53.100-139.300 0-7.100-.6-14.300-1.900-20.100-50.600 1.900-110.800 33.700-147.100 75.800-28.500 32.400-55.100 83.600-55.100 135.500 0 7.800 1.300 15.600 1.900 18.100 3.200.6 8.400 1.300 13.600 1.300 45.400 0 102.500-30.400 135.500-71.300z"
      />
    </svg>
  );
}
