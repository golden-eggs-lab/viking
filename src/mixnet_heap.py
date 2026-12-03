





from typing import List, Optional, Any, Callable
import threading
import time
import queue
import traceback
from queue import Queue, Empty
from messages import EntryStorage


class MixnetSortedList:











    def __init__(self, worker_class, k: int = None):







        self.sorted_list = []
        self.worker_class = worker_class
        self.k = k

    def insert(self, item: Any) -> bool:




        return self.insert_comparison_result(item, None)


    def _find_insert_position_from_results(self, comparison_results: List[bool]) -> int:




















        if not comparison_results:
            return 0



        for i, is_smaller in enumerate(comparison_results):
            if is_smaller:

                return i



        return len(comparison_results)

    def insert_comparison_result(self, item: Any, comparison_results: List[bool]) -> bool:











        try:

            insert_pos = self._find_insert_position_from_results(comparison_results)


            self.sorted_list.insert(insert_pos, item)


            if self.k is not None and len(self.sorted_list) > self.k:
                self.sorted_list.pop(0)



            return True

        except Exception as e:
            print(f"Error in insert_comparison_result: {e}")
            traceback.print_exc()
            return False

    def get_top_k(self) -> List[Any]:



        return self.sorted_list[:self.k]

    def pop(self) -> Optional[Any]:






        try:
            if not self.sorted_list:
                return None
            return self.sorted_list.pop(0)

        except Exception as e:
            print(f"Error in pop: {e}")
            traceback.print_exc()
            return None

    def peek(self) -> Optional[Any]:






        return self.sorted_list[0] if self.sorted_list else None

    def size(self) -> int:






        return len(self.sorted_list)

    def is_empty(self) -> bool:






        return len(self.sorted_list) == 0

    def clear(self) -> None:



        self.sorted_list.clear()

    def to_list(self) -> List[Any]:






        return self.sorted_list.copy()

    def __str__(self) -> str:






        return f"MixnetSortedList(k={self.k}): {self.sorted_list}"

    def __len__(self) -> int:






        return len(self.sorted_list)




