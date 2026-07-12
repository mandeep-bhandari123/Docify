from abc import ABC , abstractmethod
from .entities import UserCreate , UserOut , UserUpdate , UserStore

class IUserRepository(ABC):

    @abstractmethod
    async def create_user(self, user:UserCreate) ->UserStore:
        """Create a new user in the repository"""
        ...

    @abstractmethod
    async def get_user_by_email(self , email:str) ->UserOut| None:
        """Retrive a user bu their email address"""
        ...

    @abstractmethod
    async def update_user(self , email:str , user_update:UserUpdate) ->UserUpdate:
        """Update an existing user"""
        ...

    @abstractmethod
    async def delete_user(self, email:str)->None:
        """Delete a user from the repo"""
        ...


