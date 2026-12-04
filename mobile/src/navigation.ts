/** The app's screens and what each is opened with. */
export type Routes = {
  List: undefined;
  Detail: { name: string };
  /** `name`: the secret to edit; none to add one (in `folder`, if given). */
  Edit: { name?: string; folder?: string } | undefined;
  Settings: undefined;
};
